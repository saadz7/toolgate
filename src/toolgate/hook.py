"""Claude Code hook. Handles ``PreToolUse`` (decide) and ``PostToolUse`` (record).

Claude Code lets a tool call proceed when a hook crashes, so every failure here is turned
into exit code 2, which blocks the call.
"""

from __future__ import annotations

import json
from typing import Any, TextIO

from .gate import Gate


def handle(event: dict[str, Any], gate: Gate) -> dict[str, Any] | None:
    tool, arguments, call = event["tool_name"], event["tool_input"], event["tool_use_id"]
    if event["hook_event_name"] == "PostToolUse":
        gate.record("executed", tool, arguments, call)
        return None
    if event["hook_event_name"] != "PreToolUse":
        raise ValueError(f"unexpected event {event['hook_event_name']}")
    decision = gate.decide(tool, arguments, call)
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.action,
            "permissionDecisionReason": f"toolgate: {decision.reason}",
        }
    }


def main(make_gate, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    try:
        event = json.load(stdin)
        reply = handle(event, make_gate(event["session_id"]))
    except Exception as exc:
        print(f"toolgate could not check this call, so it was blocked: {exc}", file=stderr)
        return 2
    if reply:
        json.dump(reply, stdout)
    return 0
