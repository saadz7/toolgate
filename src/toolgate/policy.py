"""Policies: which tool calls run, which need a person, which never happen."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .conditions import CONDITIONS, Unclear

ACTIONS = ("deny", "ask", "allow")  # strongest first


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str


@dataclass(frozen=True)
class Rule:
    action: str
    tool: str
    when: dict[str, dict[str, Any]] = field(default_factory=dict)
    reason: str = ""

    def applies(self, tool: str, arguments: dict[str, Any]) -> bool:
        if not fnmatchcase(tool, self.tool):
            return False
        for name, tests in self.when.items():
            if name not in arguments:
                return False
            for condition, wanted in tests.items():
                try:
                    if not CONDITIONS[condition](arguments[name], wanted, self.action):
                        return False
                except Unclear:
                    if self.action == "allow":
                        return False
        return True


@dataclass(frozen=True)
class Budget:
    tool: str
    max_calls: int | None = None
    sum_of: str | None = None
    max_total: float | None = None
    then: str = "ask"

    def exceeded(self, history: Iterable[tuple[str, dict[str, Any]]], call: dict[str, Any]) -> str | None:
        """``history`` holds earlier calls in this session that were let through."""
        earlier = [arguments for tool, arguments in history if fnmatchcase(tool, self.tool)]
        if self.max_calls is not None and len(earlier) + 1 > self.max_calls:
            return f"{self.tool}: more than {self.max_calls} calls in this session"
        if self.sum_of and self.max_total is not None:
            values = [a.get(self.sum_of) for a in [*earlier, call]]
            # ``not >= 0`` also catches NaN. Negative amounts could be used to win budget back.
            if any(isinstance(v, bool) or not isinstance(v, int | float) or not v >= 0 for v in values):
                return f"{self.tool}: {self.sum_of} is missing or not a positive number"
            if sum(values) > self.max_total:
                return f"{self.tool}: {self.sum_of} would total {sum(values):g}, limit {self.max_total:g}"
        return None


@dataclass(frozen=True)
class Policy:
    rules: list[Rule]
    budgets: list[Budget] = field(default_factory=list)
    default: str = "ask"
    redact: list[str] = field(default_factory=list)
    tests: list[dict[str, Any]] = field(default_factory=list)

    def decide(
        self,
        tool: str,
        arguments: dict[str, Any],
        history: Iterable[tuple[str, dict[str, Any]]] = (),
    ) -> Decision:
        """Deny beats ask, ask beats allow. The order of rules in the file does not matter."""
        best = Decision(self.default, "no rule matched")
        matched = [r for r in self.rules if r.applies(tool, arguments)]
        for action in ACTIONS:
            rule = next((r for r in matched if r.action == action), None)
            if rule:
                best = Decision(action, rule.reason or f"{action} rule for {rule.tool}")
                break
        history = list(history)
        for budget in self.budgets:
            if fnmatchcase(tool, budget.tool) and (why := budget.exceeded(history, arguments)):
                if ACTIONS.index(budget.then) < ACTIONS.index(best.action):
                    best = Decision(budget.then, why)
        return best

    def run_tests(self) -> list[str]:
        """Run the policy's own ``[[tests]]`` and describe each failure."""
        failures = []
        for test in self.tests:
            got = self.decide(test["tool"], test.get("input", {}))
            if got.action != test["expect"]:
                failures.append(
                    f"{test['tool']} {test.get('input', {})}: "
                    f"expected {test['expect']}, got {got.action} ({got.reason})"
                )
        return failures


def _check_keys(table: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = table.keys() - allowed
    if extra:
        raise PolicyError(f"{where}: unknown key {', '.join(sorted(extra))}")


def parse_policy(data: dict[str, Any]) -> Policy:
    """Strict on purpose: a misspelt key in a safety policy must not be ignored."""
    _check_keys(data, {"default", "redact", "rules", "budgets", "tests"}, "policy")
    default = data.get("default", "ask")
    if default not in {"ask", "deny"}:
        raise PolicyError("default must be ask or deny")
    rules = []
    for number, raw in enumerate(data.get("rules", []), 1):
        where = f"rule {number}"
        _check_keys(raw, {"action", "tool", "when", "reason"}, where)
        if raw.get("action") not in ACTIONS or not raw.get("tool"):
            raise PolicyError(f"{where}: needs a tool, and an action of allow, ask or deny")
        for name, tests in raw.get("when", {}).items():
            if not isinstance(tests, dict) or not tests:
                raise PolicyError(f"{where}: when.{name} needs a condition such as {{ equals = ... }}")
            _check_keys(tests, set(CONDITIONS), f"{where}, {name}")
            if "matches" in tests:
                try:
                    re.compile(tests["matches"])
                except re.error as exc:
                    raise PolicyError(f"{where}, {name}: bad pattern: {exc}") from exc
        rules.append(Rule(**raw))
    budgets = []
    for number, raw in enumerate(data.get("budgets", []), 1):
        where = f"budget {number}"
        _check_keys(raw, {"tool", "max_calls", "sum_of", "max_total", "then"}, where)
        if not raw.get("tool") or raw.get("then", "ask") not in {"ask", "deny"}:
            raise PolicyError(f"{where}: needs a tool, and then = ask or deny")
        if ("sum_of" in raw) != ("max_total" in raw):
            raise PolicyError(f"{where}: sum_of and max_total go together")
        if "max_calls" not in raw and "sum_of" not in raw:
            raise PolicyError(f"{where}: needs max_calls, or sum_of with max_total")
        budgets.append(Budget(**raw))
    for number, raw in enumerate(data.get("tests", []), 1):
        _check_keys(raw, {"tool", "input", "expect"}, f"test {number}")
        if not raw.get("tool") or raw.get("expect") not in ACTIONS:
            raise PolicyError(f"test {number}: needs a tool, and expect = allow, ask or deny")
    return Policy(rules, budgets, default, data.get("redact", []), data.get("tests", []))


def load_policy(path: str | Path) -> Policy:
    try:
        return parse_policy(tomllib.loads(Path(path).read_text(encoding="utf-8")))
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{path}: {exc}") from exc
