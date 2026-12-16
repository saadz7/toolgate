"""Run a scripted agent through the gate. No API key needed.

python examples/refund_desk.py
"""

import tempfile
from pathlib import Path
from types import SimpleNamespace

from toolgate import AuditLog, Gate, load_policy

REQUESTS = [
    ("get_order", {"order": "AX-1"}),
    ("issue_refund", {"order": "AX-1", "amount": 450}),
    ("issue_refund", {"order": "AX-2", "amount": 450}),
    ("issue_refund", {"order": "AX-3", "amount": 450}),  # fine alone, over budget in total
    ("issue_refund", {"order": "AX-4", "amount": 7000}),
    ("delete_customer", {"id": 9}),
]
TOOLS = {
    "get_order": lambda order: {"order": order, "status": "returned"},
    "issue_refund": lambda order, amount: f"refunded {amount} on {order}",
    "delete_customer": lambda id: "deleted",  # noqa: A002
}


def nobody_home(tool, arguments, reason):
    """An approver that always says no. Swap in console_approver to decide yourself."""
    return False


with tempfile.TemporaryDirectory() as folder:
    policy = load_policy(Path(__file__).with_name("office.toml"))
    log = AuditLog(Path(folder) / "audit.jsonl")
    gate = Gate(policy, log, approver=nobody_home)
    blocks = [
        SimpleNamespace(type="tool_use", id=f"toolu_{i}", name=name, input=arguments)
        for i, (name, arguments) in enumerate(REQUESTS)
    ]
    for (name, arguments), result in zip(REQUESTS, gate.run_tool_uses(blocks, TOOLS), strict=True):
        print(
            f"{'BLOCKED' if result['is_error'] else 'ran':<8}{name} {arguments}\n        {result['content']}"
        )

    print("\nlog:", log.verify())
    log.path.write_text(log.path.read_text().replace('"amount": 450', '"amount": 45', 1))
    print("after editing one record:", log.verify())
