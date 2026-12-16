from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from . import hook
from .audit import AuditLog
from .gate import Gate
from .policy import load_policy


def _log(path: str) -> AuditLog:
    key = os.environ.get("TOOLGATE_KEY")
    return AuditLog(path, key.encode() if key else None)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="toolgate", description="Approval rules, budgets and an audit log for agent tool calls."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="show what a policy would do with one call")
    check.add_argument("policy")
    check.add_argument("tool")
    check.add_argument("input", nargs="?", default="{}", help="tool input as JSON")

    test = commands.add_parser("test", help="run the tests written in the policy file")
    test.add_argument("policy")

    verify = commands.add_parser("verify", help="check that an audit log has not been altered")
    verify.add_argument("log")
    verify.add_argument("--head", help="a head hash you stored earlier; detects removed records")

    run = commands.add_parser("hook", help="run as a Claude Code hook")
    run.add_argument("--policy", required=True)
    run.add_argument("--log", required=True)

    args = parser.parse_args(argv)
    if args.command == "hook":

        def make_gate(session: str) -> Gate:
            return Gate(load_policy(args.policy), _log(args.log), session=session)

        return hook.main(make_gate, sys.stdin, sys.stdout, sys.stderr)
    try:
        if args.command == "verify":
            if not os.path.exists(args.log):
                raise FileNotFoundError(f"no log at {args.log}")
            result = _log(args.log).verify(args.head)
            if result.ok:
                print(f"ok: {result.records} records, head {result.head}")
            else:
                print(f"ALTERED: {result.problem}")
            return 0 if result.ok else 1
        policy = load_policy(args.policy)
        if args.command == "check":
            decision = policy.decide(args.tool, json.loads(args.input))
            print(f"{decision.action}: {decision.reason}")
            return 0
        failures = policy.run_tests()
        for failure in failures:
            print(f"FAIL {failure}")
        print(f"{len(policy.tests) - len(failures)} of {len(policy.tests)} policy tests passed")
        return 1 if failures or not policy.tests else 0
    except (OSError, ValueError) as exc:
        print(f"toolgate: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
