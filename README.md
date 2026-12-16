# toolgate

[![tests](https://github.com/saadz7/toolgate/actions/workflows/ci.yml/badge.svg)](https://github.com/saadz7/toolgate/actions/workflows/ci.yml)

**Approval rules, budgets and a tamper-evident audit log for agent tool calls.**

An agent that can send email and issue refunds needs limits that do not depend on the model following
instructions. toolgate sits between the model's request and the tool. Each call is allowed, refused, or
held for a person, and every decision is written to a log that shows if anyone has edited it.

It works with the Claude API tool loop and as a [Claude Code hook](#use-it-in-claude-code).

```text
$ python examples/refund_desk.py
ran     get_order {'order': 'AX-1'}
ran     issue_refund {'order': 'AX-1', 'amount': 450}
ran     issue_refund {'order': 'AX-2', 'amount': 450}
BLOCKED issue_refund {'order': 'AX-3', 'amount': 450}
        issue_refund was not approved: issue_refund: amount would total 1350, limit 1000
BLOCKED issue_refund {'order': 'AX-4', 'amount': 7000}
        issue_refund was blocked by policy: refunds above 5,000 are made by the finance team
```

(Output shortened. The third refund is fine on its own; the running total is what stops it.)

## Install

```bash
pip install git+https://github.com/saadz7/toolgate
```

Python 3.11+, no dependencies.

## Write a policy

```toml
default = "ask"              # or "deny". "allow" is not accepted.
redact = ["password"]        # these fields never reach the log

[[rules]]
tool = "send_email"
action = "allow"
when.to = { email_domain = ["example.com"] }

[[rules]]
tool = "issue_refund"
action = "deny"
when.amount = { above = 5000 }
reason = "refunds above 5,000 are made by the finance team"

[[budgets]]
tool = "issue_refund"
sum_of = "amount"
max_total = 1000             # per session; beyond this, ask

[[tests]]                    # run with: toolgate test policy.toml
tool = "issue_refund"
input = { amount = "9000" }  # text, not a number
expect = "deny"
```

Deny beats ask and ask beats allow, so the order of rules never matters.

| Condition | True when |
|---|---|
| `equals`, `one_of` | The value is exactly this, including its type |
| `at_most`, `above` | Numeric limits |
| `matches`, `contains` | Whole-value regex, or a substring |
| `email_domain` | Every recipient is at one of these domains |
| `under` | The path is inside a folder, after resolving `..` and symlinks |
| `command` | The shell command starts with these words |

Policies are code, so they carry their own tests. `toolgate test` fails if there are none.

## Use it with the Claude API

```python
from toolgate import AuditLog, Gate, console_approver, load_policy

gate = Gate(load_policy("policy.toml"), AuditLog("audit.jsonl"), approver=console_approver)

# inside your agent loop, after client.messages.create(...)
if response.stop_reason == "tool_use":
    results = gate.run_tool_uses(response.content, {"issue_refund": issue_refund})
    messages += [
        {"role": "assistant", "content": response.content},
        {"role": "user", "content": results},
    ]
```

Refusals go back to the model as tool errors with the reason, so it can explain or take another route.
An approver is any function that takes the tool, its input and the reason, and returns `True`. It can ask
in a terminal, in Teams, or in your own app. With no approver, calls that need approval are refused.

## Use it in Claude Code

In `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "toolgate hook --policy toolgate.toml --log .toolgate/audit.jsonl",
            "onFailure": "block"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "toolgate hook --policy toolgate.toml --log .toolgate/audit.jsonl"
          }
        ]
      }
    ]
  }
}
```

[`examples/claude_code.toml`](examples/claude_code.toml) is a starting policy. `allow` skips Claude Code's
prompt, `ask` shows it, and `deny` blocks the call and tells Claude why.

Claude Code lets a call through when a hook crashes. toolgate therefore turns its own errors into a block.
`"onFailure": "block"` covers the case where toolgate cannot start at all, and needs Claude Code 2.1.295
or later ([hooks reference](https://code.claude.com/docs/en/hooks)).

## Check the log

```bash
toolgate verify audit.jsonl
toolgate verify audit.jsonl --head <hash you saved earlier>
```

Every record contains the hash of the one before it, so editing, removing or reordering records breaks the
chain. Two limits to know about:

- Cutting records off the **end** leaves a valid, shorter chain. Save the latest head somewhere else and
  pass it with `--head` to catch that.
- Without a key, someone who can write the file can rebuild the whole chain. Set `TOOLGATE_KEY`, stored
  away from the log, to seal records with an HMAC.

## Design decisions

**Surprises never widen access.** If a value has the wrong type to be judged (`"9000"` where a number
belongs), allow rules do not match and deny rules do.

**Deciding and counting are one step.** Budgets are worked out from the log while holding a file lock, so
two parallel refunds cannot both spend the same remaining amount. The tests check this with threads and
with separate processes.

**What was approved is what runs.** The input is copied before it is shown to anyone. Changing the original
while an approval is pending has no effect.

**Allowed commands must be plain.** `git status` in an allow rule does not permit `git status; rm -rf /`,
a pipe, a redirect or a substitution.

## What it does not do

toolgate decides on tool *requests*. It is not a sandbox. An allowed `pytest` can run any code in the
repository, and a deny rule for a command can be dodged by a script that does the same thing. Rely on a
short allow list with `default = "ask"`, treat deny rules as a convenience, and use OS-level isolation for
code you do not trust.

## Develop

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check .
```

MIT licensed.
