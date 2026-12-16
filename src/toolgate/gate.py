"""The gate that sits between a model's tool request and the tool."""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .audit import AuditLog
from .policy import Decision, Policy

Approver = Callable[[str, dict[str, Any], str], bool]
REDACTED = "[redacted]"


class Denied(Exception):
    """The call did not run. The message is safe to show to the model."""


def redact(value: Any, names: Iterable[str]) -> Any:
    hidden = {n.lower() for n in names}
    if isinstance(value, dict):
        return {k: REDACTED if k.lower() in hidden else redact(v, hidden) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, hidden) for v in value]
    return value


def console_approver(tool: str, arguments: dict[str, Any], reason: str) -> bool:
    print(f"\n{tool} needs approval: {reason}\n{json.dumps(arguments, indent=2, ensure_ascii=False)}")
    return input("Run it? Type yes to approve: ").strip().lower() == "yes"


class Gate:
    def __init__(
        self,
        policy: Policy,
        log: AuditLog,
        *,
        approver: Approver | None = None,
        session: str | None = None,
    ) -> None:
        """Without an approver, every call that needs approval is refused."""
        self.policy = policy
        self.log = log
        self.approver = approver
        self.session = session or uuid.uuid4().hex

    def _history(self, records: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
        """Calls in this session that were let through, counting each call once."""
        calls = {
            r["call"]: (r["tool"], r["input"])
            for r in records
            if r.get("session") == self.session and r["event"] in {"allow", "approved", "executed"}
        }
        return list(calls.values())

    def decide(self, tool: str, arguments: dict[str, Any], call: str) -> Decision:
        """Apply the policy and record the decision.

        Both happen under one lock, so parallel calls cannot each see the same spare budget.
        """
        with self.log.locked():
            records = self.log.records()
            decision = self.policy.decide(tool, arguments, self._history(records))
            self._append(records, decision.action, tool, arguments, call, decision.reason)
        return decision

    def record(self, event: str, tool: str, arguments: dict[str, Any], call: str, note: str = "") -> None:
        with self.log.locked():
            self._append(self.log.records(), event, tool, arguments, call, note)

    def _append(self, records, event, tool, arguments, call, note) -> None:
        self.log.append(
            records,
            event=event,
            session=self.session,
            call=call,
            tool=tool,
            input=redact(arguments, self.policy.redact),
            note=note,
        )

    def call(
        self, tool: str, arguments: Mapping[str, Any], run: Callable[..., Any], *, call: str | None = None
    ) -> Any:
        """Run a tool if the policy, and where needed a person, agrees."""
        call = call or uuid.uuid4().hex
        # What was checked and approved is what runs, even if the caller's dict changes meanwhile.
        fixed = copy.deepcopy(dict(arguments))
        decision = self.decide(tool, fixed, call)
        if decision.action == "deny":
            raise Denied(f"{tool} was blocked by policy: {decision.reason}")
        if decision.action == "ask":
            approved = bool(
                self.approver and self.approver(tool, copy.deepcopy(fixed), decision.reason) is True
            )
            self.record("approved" if approved else "refused", tool, fixed, call)
            if not approved:
                raise Denied(f"{tool} was not approved: {decision.reason}")
        try:
            result = run(**copy.deepcopy(fixed))
        except Exception as exc:
            self.record("failed", tool, fixed, call, type(exc).__name__)
            raise
        self.record("executed", tool, fixed, call)
        return result

    def run_tool_uses(
        self, content: Iterable[Any], tools: Mapping[str, Callable[..., Any]]
    ) -> list[dict[str, Any]]:
        """Handle every ``tool_use`` block in a Claude response; returns the ``tool_result`` blocks."""
        results = []
        for block in content:
            if block.type != "tool_use":
                continue
            try:
                if block.name not in tools:
                    raise Denied(f"there is no tool called {block.name}")
                value = self.call(block.name, block.input, tools[block.name], call=block.id)
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
                failed = False
            except Denied as exc:
                text, failed = str(exc), True
            except Exception as exc:  # tool errors go back to the model so it can recover
                text, failed = f"{type(exc).__name__}: {exc}", True
            results.append(
                {"type": "tool_result", "tool_use_id": block.id, "content": text, "is_error": failed}
            )
        return results
