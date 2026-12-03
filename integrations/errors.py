"""Exceptions raised when a callback prevents a tool call."""


class GateBlockedError(Exception):
    """A tool call was denied by the gate."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(f"Gate denied {decision.tool}: {', '.join(decision.reasons)}")


class GateApprovalRequiredError(Exception):
    """A tool call requires an approval that was not granted."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(f"Gate approval required for {decision.tool}")
