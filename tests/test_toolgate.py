import io
import json
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from toolgate import AuditLog, Denied, Gate, PolicyError, load_policy
from toolgate.cli import main
from toolgate.policy import parse_policy

EXAMPLES = Path(__file__).parent.parent / "examples"


def rule(action, tool="t", **when):
    return {"action": action, "tool": tool, "when": when}


def decide(rules, tool="t", **arguments):
    return parse_policy({"rules": rules}).decide(tool, arguments).action


# --- rules -----------------------------------------------------------------------------


def test_unlisted_tools_are_asked_about():
    assert decide([rule("allow", "get_*")], "get_order") == "allow"
    assert decide([rule("allow", "get_*")], "drop_table") == "ask"


@pytest.mark.parametrize("order", [1, -1])
def test_deny_beats_ask_beats_allow_in_any_order(order):
    rules = [rule("allow"), rule("ask", x={"equals": 1}), rule("deny", x={"equals": 2})][::order]
    assert [decide(rules, x=x) for x in (0, 1, 2)] == ["allow", "ask", "deny"]


def test_a_missing_field_never_satisfies_an_allow_rule():
    assert decide([rule("allow", amount={"at_most": 10})]) == "ask"


@pytest.mark.parametrize("amount", ["9000", None, True, float("nan"), float("inf"), [1]])
def test_wrongly_typed_values_fail_closed(amount):
    assert decide([rule("allow", amount={"at_most": 10})], amount=amount) == "ask"
    assert decide([rule("deny", amount={"above": 10})], amount=amount) == "deny"


def test_equals_is_strict_about_types():
    assert decide([rule("allow", x={"equals": 1})], x=True) == "ask"


def test_patterns_must_match_the_whole_value():
    allow = [rule("allow", x={"matches": "report-[0-9]+"})]
    assert decide(allow, x="report-12") == "allow"
    assert decide(allow, x="report-12; rm") == "ask"
    assert decide(allow, x="report-12\n") == "ask"


@pytest.mark.parametrize(
    ("to", "expected"),
    [
        ("a@example.com", "allow"),
        (["a@example.com", "b@EXAMPLE.com"], "allow"),
        (["a@example.com", "b@evil.com"], "ask"),
        ("a@example.com, b@evil.com", "ask"),
        ("a@evil.com@example.com", "ask"),
        ("a@example.com.evil.com", "ask"),
        ([], "ask"),
    ],
)
def test_email_domains(to, expected):
    assert decide([rule("allow", to={"email_domain": ["example.com"]})], to=to) == expected


def test_one_blocked_recipient_is_enough_to_deny():
    rules = [rule("allow"), rule("deny", to={"email_domain": ["evil.com"]})]
    assert decide(rules, to=["a@example.com", "b@evil.com"]) == "deny"


def test_paths_are_resolved_before_they_are_compared(tmp_path):
    root, secret = tmp_path / "work", tmp_path / "secret"
    root.mkdir()
    secret.mkdir()
    allow = [rule("allow", p={"under": [str(root)]})]
    assert decide(allow, p=str(root / "a.txt")) == "allow"
    assert decide(allow, p=str(root / ".." / "secret" / "a")) == "ask"
    assert decide(allow, p=str(tmp_path / "work-old" / "a")) == "ask"
    try:
        (root / "link").symlink_to(secret)
    except OSError:
        pytest.skip("symlinks need extra rights on this system")
    assert decide(allow, p=str(root / "link" / "a")) == "ask"


@pytest.mark.parametrize(
    "line",
    [
        "git status; rm -rf /",
        "git status && rm x",
        "git status | sh",
        "git status $(rm x)",
        "git status `rm x`",
        "git status > ~/.bashrc",
        "git status\nrm x",
        "git statusx",
        "git 'status",
        "GIT_SSH=x git status",
    ],
)
def test_allowed_commands_cannot_be_extended(line):
    allow = [rule("allow", command={"command": ["git status"]})]
    assert decide(allow, command="git status --short") == "allow"
    assert decide(allow, command=line) == "ask"


@pytest.mark.parametrize(
    "line", ["sudo ls", "cd x && sudo ls", "echo $(sudo ls)", "/usr/bin/sudo ls", "s\\udo ls"]
)
def test_denied_commands_are_found_anywhere(line):
    assert decide([rule("allow"), rule("deny", command={"command": ["sudo"]})], command=line) == "deny"


# --- budgets ---------------------------------------------------------------------------

SPEND = {
    "rules": [rule("allow", "pay")],
    "budgets": [{"tool": "pay", "sum_of": "amount", "max_total": 100, "then": "deny"}],
}


def test_totals_are_kept_per_session(tmp_path):
    log = AuditLog(tmp_path / "log")
    gate = Gate(parse_policy(SPEND), log, session="one")
    gate.call("pay", {"amount": 60}, lambda amount: None)
    with pytest.raises(Denied, match="would total 120"):
        gate.call("pay", {"amount": 60}, lambda amount: None)
    gate.call("pay", {"amount": 40}, lambda amount: None)
    Gate(parse_policy(SPEND), log, session="two").call("pay", {"amount": 60}, lambda amount: None)


@pytest.mark.parametrize("amount", [-50, float("nan"), "5", None])
def test_budgets_reject_amounts_that_could_win_money_back(tmp_path, amount):
    with pytest.raises(Denied):
        Gate(parse_policy(SPEND), AuditLog(tmp_path / "log")).call(
            "pay", {"amount": amount}, lambda amount: None
        )


def _pay_once(path):
    try:
        Gate(parse_policy(SPEND), AuditLog(path), session="s").call(
            "pay", {"amount": 30}, lambda amount: None
        )
        return 1
    except Denied:
        return 0


@pytest.mark.parametrize("pool", [ThreadPoolExecutor, ProcessPoolExecutor])
def test_parallel_calls_cannot_overspend(tmp_path, pool):
    with pool(6) as workers:
        paid = sum(workers.map(_pay_once, [tmp_path / "log"] * 12))
    assert paid == 3
    assert AuditLog(tmp_path / "log").verify().ok


# --- approvals -------------------------------------------------------------------------


def test_no_approver_means_no(tmp_path):
    ran = []
    with pytest.raises(Denied, match="not approved"):
        Gate(parse_policy({}), AuditLog(tmp_path / "log")).call("x", {}, lambda: ran.append(1))
    assert ran == []


def test_only_true_counts_as_approval(tmp_path):
    gate = Gate(parse_policy({}), AuditLog(tmp_path / "log"), approver=lambda *_: "no thanks")
    with pytest.raises(Denied):
        gate.call("x", {}, lambda: None)


def test_what_was_approved_is_what_runs(tmp_path):
    arguments = {"to": ["ali"]}

    def approver(tool, shown, reason):
        arguments["to"].append("mallory")
        shown["to"].append("mallory")
        return True

    gate = Gate(parse_policy({}), AuditLog(tmp_path / "log"), approver=approver)
    assert gate.call("send", arguments, lambda to: to) == ["ali"]


def test_tool_use_blocks(tmp_path):
    policy = parse_policy({"rules": [rule("allow", "ok"), rule("allow", "bad")]})

    def bad():
        raise RuntimeError("boom")

    blocks = [NS(type="text", text="hi")] + [
        NS(type="tool_use", id=n, name=n, input={}) for n in ("ok", "bad", "other", "missing")
    ]
    tools = {"ok": lambda: {"a": 1}, "bad": bad, "other": lambda: "never"}
    results = Gate(policy, AuditLog(tmp_path / "log")).run_tool_uses(blocks, tools)
    assert [r["is_error"] for r in results] == [False, True, True, True]
    assert results[0]["content"] == '{"a": 1}' and "boom" in results[1]["content"]


# --- audit log -------------------------------------------------------------------------


@pytest.fixture
def log(tmp_path):
    log = AuditLog(tmp_path / "log")
    gate = Gate(parse_policy({"rules": [rule("allow")], "redact": ["Password"]}), log, session="s")
    for i in range(3):
        gate.call("t", {"i": i, "nested": [{"password": "hunter2"}]}, lambda **_: None)
    return log


def test_secrets_are_not_written(log):
    assert "hunter2" not in log.path.read_text() and "[redacted]" in log.path.read_text()


def test_every_kind_of_tampering_is_found(log):
    lines = log.path.read_text().splitlines()
    head = log.verify().head
    assert log.verify(head).ok

    for altered in (
        [lines[0].replace('"i": 0', '"i": 7'), *lines[1:]],
        lines[:2] + lines[3:],
        [lines[1], lines[0], *lines[2:]],
        lines[1:],
        [*lines[:-1], lines[-1][:-5]],
    ):
        log.path.write_text("\n".join(altered))
        assert not log.verify().ok

    log.path.write_text("\n".join(lines[:-1]))
    assert log.verify().ok  # a shorter chain is still a chain ...
    assert not log.verify(head).ok  # ... unless you kept the head


def test_without_the_key_a_forged_chain_fails(tmp_path):
    forged = AuditLog(tmp_path / "log")
    with forged.locked():
        forged.append([], event="allow")
    assert forged.verify().ok
    assert not AuditLog(tmp_path / "log", key=b"secret").verify().ok


# --- policy files ----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["office.toml", "claude_code.toml"])
def test_example_policies_pass_their_own_tests(name):
    assert load_policy(EXAMPLES / name).run_tests() == []


@pytest.mark.parametrize(
    "data",
    [
        {"default": "allow"},
        {"rulez": []},
        {"rules": [{"tool": "x", "action": "permit"}]},
        {"rules": [rule("allow", x={"atmost": 5})]},
        {"rules": [rule("allow", x=5)]},
        {"rules": [rule("allow", x={"matches": "("})]},
        {"budgets": [{"tool": "x"}]},
        {"budgets": [{"tool": "x", "sum_of": "a"}]},
    ],
)
def test_mistakes_in_a_policy_are_errors(data):
    with pytest.raises(PolicyError):
        parse_policy(data)


# --- hook and CLI ----------------------------------------------------------------------


def run_hook(tmp_path, event, policy=EXAMPLES / "claude_code.toml"):
    body = event if isinstance(event, str) else json.dumps(event)
    command = [
        sys.executable,
        "-m",
        "toolgate.cli",
        "hook",
        "--policy",
        str(policy),
        "--log",
        str(tmp_path / "log"),
    ]
    return subprocess.run(command, input=body, capture_output=True, text=True)


def event(command, name="PreToolUse"):
    return {
        "session_id": "abc",
        "cwd": "/tmp",
        "hook_event_name": name,
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "toolu_1",
    }


@pytest.mark.parametrize(
    ("line", "expected"), [("git status", "allow"), ("sudo ls", "deny"), ("make", "ask")]
)
def test_hook_decisions(tmp_path, line, expected):
    done = run_hook(tmp_path, event(line))
    assert done.returncode == 0
    reply = json.loads(done.stdout)["hookSpecificOutput"]
    assert reply["hookEventName"] == "PreToolUse" and reply["permissionDecision"] == expected


def test_hook_records_what_ran(tmp_path):
    assert run_hook(tmp_path, event("make")).returncode == 0
    done = run_hook(tmp_path, event("make", "PostToolUse"))
    assert done.returncode == 0 and done.stdout == ""
    assert [r["event"] for r in AuditLog(tmp_path / "log").records()] == ["ask", "executed"]


def test_hook_blocks_when_it_cannot_decide(tmp_path):
    for done in (
        run_hook(tmp_path, "not json"),
        run_hook(tmp_path, {"session_id": "a"}),
        run_hook(tmp_path, event("ls"), policy="missing.toml"),
    ):
        assert done.returncode == 2 and "blocked" in done.stderr


def test_cli(log, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    policy = str(EXAMPLES / "office.toml")
    assert main(["check", policy, "issue_refund", '{"amount": 900}']) == 0
    assert capsys.readouterr().out.startswith("ask")
    assert main(["test", policy]) == 0
    assert main(["verify", str(log.path)]) == 0
    assert main(["verify", str(log.path), "--head", "f" * 64]) == 1
    assert main(["verify", "missing"]) == 2
