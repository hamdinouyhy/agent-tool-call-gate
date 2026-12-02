"""Small SQL lexer and conservative SELECT-only classifier."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Token:
    kind: str
    value: str


def tokenize(sql: str) -> list[Token]:
    tokens = []
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch.isspace():
            i += 1
        elif sql.startswith("--", i):
            end = sql.find("\n", i + 2)
            i = len(sql) if end < 0 else end + 1
        elif sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            i = len(sql) if end < 0 else end + 2
        elif ch in "'\"`[":
            end_quote = "]" if ch == "[" else ch
            j = i + 1
            content = []
            while j < len(sql):
                if sql[j] == end_quote:
                    if j + 1 < len(sql) and sql[j + 1] == end_quote:
                        content.append(end_quote)
                        j += 2
                        continue
                    j += 1
                    break
                content.append(sql[j])
                j += 1
            else:
                tokens.append(Token("invalid", sql[i:]))
                break
            tokens.append(
                Token("literal" if ch == "'" else "identifier", "".join(content))
            )
            i = j
        elif ch.isalnum() or ch in "_$":
            j = i + 1
            while j < len(sql) and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            tokens.append(Token("word", sql[i:j]))
            i = j
        else:
            tokens.append(Token("punct", ch))
            i += 1
    return tokens


def _keyword(token: Token, name: str) -> bool:
    return token.kind == "word" and token.value.upper() == name


def _balanced_end(tokens: list[Token], start: int) -> int | None:
    if (
        start >= len(tokens)
        or tokens[start].value != "("
        or tokens[start].kind != "punct"
    ):
        return None
    depth = 0
    for i in range(start, len(tokens)):
        token = tokens[i]
        if token.kind == "punct" and token.value == "(":
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _select_start(tokens: list[Token]) -> bool:
    if not tokens:
        return False
    if _keyword(tokens[0], "SELECT"):
        return True
    if not _keyword(tokens[0], "WITH"):
        return False
    i = 1
    if i < len(tokens) and _keyword(tokens[i], "RECURSIVE"):
        i += 1
    while i < len(tokens):
        if tokens[i].kind not in {"word", "identifier"}:
            return False
        i += 1
        if i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value == "(":
            end = _balanced_end(tokens, i)
            if end is None:
                return False
            i = end + 1
        if i >= len(tokens) or not _keyword(tokens[i], "AS"):
            return False
        i += 1
        end = _balanced_end(tokens, i)
        if end is None or not _select_start(tokens[i + 1 : end]):
            return False
        i = end + 1
        if i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value == ",":
            i += 1
            continue
        return i < len(tokens) and _keyword(tokens[i], "SELECT")
    return False


def classify_sql(sql: str) -> str | None:
    tokens = tokenize(sql)
    if not _select_start(tokens):
        return "sql:not_select"
    semicolons = [
        i
        for i, token in enumerate(tokens)
        if token.kind == "punct" and token.value == ";"
    ]
    if semicolons and (len(semicolons) > 1 or semicolons[0] != len(tokens) - 1):
        return "sql:stacked"
    # A second statement needs no semicolon to run: "SELECT 1 DELETE FROM
    # customers" is two statements. String literals are literal tokens, so
    # "WHERE note = 'delete the file'" still allows, and identifiers such as
    # a column named update_count are not words in this set. REPLACE and
    # TRUNCATE are deliberately absent: both are scalar functions in some
    # dialects, so a bare word scan would deny legitimate SELECTs. GRANT
    # and REVOKE are absent for the same reason: neither is a SQLite
    # statement, so "SELECT grant FROM t" and "SELECT 1 AS grant" are
    # valid SQLite, and "SELECT 1 GRANT ..." is invalid SQL everywhere;
    # the stacked form is still caught by the semicolon check above.
    # This runs before the INTO check: "SELECT 1 INSERT INTO log VALUES (1)" is a
    # second statement, not a SELECT ... INTO.
    if any(
        token.kind == "word"
        and token.value.upper()
        in {"DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "CREATE"}
        for token in tokens
    ):
        return "sql:not_select"
    if any(
        _keyword(token, "INTO") and (i == 0 or not _keyword(tokens[i - 1], "AS"))
        for i, token in enumerate(tokens)
    ):
        return "sql:select_into"
    return None


def read_tables(sql: str) -> set[str] | None:
    """Return source names, or None when conservative extraction is uncertain."""
    tokens = tokenize(sql)
    if any(token.kind == "invalid" for token in tokens):
        return None
    depth = 0
    from_depths: set[int] = set()
    tables: set[str] = set()
    want_table = False
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "punct" and token.value == "(":
            if want_table:
                # A parenthesized subquery can be scanned, but other constructs
                # are ambiguous; conservatively taint in either case.
                return None
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            from_depths.discard(depth)
            depth -= 1
            if depth < 0:
                return None
        elif token.kind == "word" and token.value.upper() in {"FROM", "JOIN"}:
            want_table = True
            from_depths.add(depth)
        elif token.kind == "word" and token.value.upper() in {
            "WHERE",
            "GROUP",
            "ORDER",
            "LIMIT",
            "HAVING",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "RETURNING",
        }:
            from_depths.discard(depth)
        elif token.kind == "punct" and token.value == "," and depth in from_depths:
            want_table = True
        elif want_table:
            if token.kind not in {"word", "identifier"}:
                return None
            name = token.value
            if (
                i + 2 < len(tokens)
                and tokens[i + 1].kind == "punct"
                and tokens[i + 1].value == "."
                and tokens[i + 2].kind in {"word", "identifier"}
            ):
                name = tokens[i + 2].value
                i += 2
            tables.add(name.casefold())
            want_table = False
        i += 1
    if want_table or depth != 0:
        return None
    return tables
