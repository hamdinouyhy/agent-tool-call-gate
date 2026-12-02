"""Single-writer SQLite audit log with a verifiable hash chain."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class AuditError(RuntimeError):
    """An audit operation failed; no decision should be returned."""


FIELDS = (
    "seq",
    "entry_type",
    "ts",
    "call_id",
    "agent_id",
    "tool",
    "arguments_redacted",
    "verdict",
    "reasons",
    "risk_score",
    "policy_hash",
    "prev_hash",
)
GENESIS = "agentgate-genesis-1"


def _hash(row: dict[str, Any]) -> str:
    payload = {name: row[name] for name in FIELDS}
    canonical = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Verification:
    ok: bool
    broken_seq: int | None
    head_hash: str


class AuditLog:
    """Own a database file until closed. Only append operations are exposed."""

    def __init__(self, path: str | Path):
        self._lock_fd = None
        self._connection = None
        try:
            path = str(path)
            if path != ":memory:":
                self._lock_fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._connection = sqlite3.connect(path, isolation_level=None)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=DELETE")
            self._connection.execute("PRAGMA synchronous=NORMAL")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS entries (
                seq INTEGER PRIMARY KEY, entry_type TEXT NOT NULL, ts REAL NOT NULL,
                call_id TEXT NOT NULL, agent_id TEXT NOT NULL, tool TEXT NOT NULL,
                arguments_redacted TEXT NOT NULL, verdict TEXT NOT NULL, reasons TEXT NOT NULL,
                risk_score INTEGER NOT NULL, policy_hash TEXT NOT NULL, prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )""")
            verification = self.verify()
            if not verification.ok:
                raise AuditError("existing audit chain is invalid")
            row = self._connection.execute(
                "SELECT seq FROM entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            self._seq = row[0] if row else 0
            self._head_hash = verification.head_hash
        except (OSError, sqlite3.Error, AuditError, KeyError, IndexError) as exc:
            self.close()
            raise AuditError("cannot open audit log") from exc

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def append(
        self,
        *,
        entry_type: str,
        ts: float,
        call_id: str,
        agent_id: str,
        tool: str,
        arguments_redacted: Any,
        verdict: str,
        reasons: list[str],
        risk_score: int,
        policy_hash: str,
    ) -> str:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            row = {
                "seq": self._seq + 1,
                "entry_type": entry_type,
                "ts": float(ts) if ts != 0 else 0.0,
                "call_id": call_id,
                "agent_id": agent_id,
                "tool": tool,
                "arguments_redacted": json.dumps(
                    arguments_redacted,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ),
                "verdict": verdict,
                "reasons": json.dumps(
                    reasons, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                ),
                "risk_score": risk_score,
                "policy_hash": policy_hash,
                "prev_hash": self._head_hash,
            }
            digest = _hash(row)
            self._connection.execute("BEGIN IMMEDIATE")
            last = self._connection.execute(
                "SELECT seq, row_hash FROM entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if (last is None and self._seq != 0) or (
                last is not None and (last[0], last[1]) != (self._seq, self._head_hash)
            ):
                raise AuditError("audit head changed")
            self._connection.execute(
                "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                tuple(row[name] for name in FIELDS) + (digest,),
            )
            self._connection.execute("COMMIT")
            self._seq += 1
            self._head_hash = digest
            return digest
        except (
            sqlite3.Error,
            OSError,
            ValueError,
            TypeError,
            OverflowError,
            AuditError,
        ) as exc:
            try:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise AuditError("audit append failed") from exc

    def read(self) -> list[dict[str, Any]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            return [
                dict(row)
                for row in self._connection.execute(
                    "SELECT * FROM entries ORDER BY seq"
                )
            ]
        except sqlite3.Error as exc:
            raise AuditError("audit read failed") from exc

    def verify(self, expected_head: str | None = None) -> Verification:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            previous = GENESIS
            expected_seq = 1
            for row in self._connection.execute("SELECT * FROM entries ORDER BY seq"):
                data = dict(row)
                if (
                    data["seq"] != expected_seq
                    or data["prev_hash"] != previous
                    or _hash(data) != data["row_hash"]
                ):
                    return Verification(False, expected_seq, previous)
                previous = data["row_hash"]
                expected_seq += 1
            if expected_head is not None and previous != expected_head:
                return Verification(False, expected_seq, previous)
            return Verification(True, None, previous)
        except (sqlite3.Error, TypeError, ValueError, OverflowError, KeyError, IndexError) as exc:
            raise AuditError("audit verification failed") from exc

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None
