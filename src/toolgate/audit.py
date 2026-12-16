"""An append-only log in which every record seals the one before it.

Changing, removing or reordering a record breaks every hash after it. With a key, the hashes
are HMACs, so someone who can edit the file still cannot recompute them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


@dataclass(frozen=True)
class Verification:
    ok: bool
    records: int
    head: str
    problem: str | None = None


class AuditLog:
    def __init__(self, path: str | Path, key: bytes | None = None) -> None:
        self.path = Path(path)
        self.key = key

    def _seal(self, body: dict[str, Any]) -> str:
        data = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        if self.key:
            return hmac.new(self.key, data, hashlib.sha256).hexdigest()
        return hashlib.sha256(data).hexdigest()

    @contextmanager
    def locked(self, timeout: float = 10.0) -> Iterator[None]:
        """Hold an exclusive lock. Works across processes, and on Windows."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = self.path.with_name(self.path.name + ".lock")
        deadline = time.monotonic() + timeout
        while True:
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                break
            except (FileExistsError, PermissionError):  # Windows may raise either
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{lock} is held; delete it if no other process is running") from None
                time.sleep(0.01)
        try:
            yield
        finally:
            lock.unlink(missing_ok=True)

    def records(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]

    def append(self, records: list[dict[str, Any]], **fields: Any) -> dict[str, Any]:
        """Add a record. The caller holds the lock and passes the records it has just read."""
        body = {
            "seq": len(records),
            "at": round(time.time(), 3),
            **fields,
            "prev": records[-1]["hash"] if records else GENESIS,
        }
        record = {**body, "hash": self._seal(body)}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        records.append(record)
        return record

    def verify(self, expected_head: str | None = None) -> Verification:
        """Check the chain.

        Deleting records from the end leaves a valid, shorter chain. To catch that, keep the
        latest head somewhere else and pass it as ``expected_head``.
        """
        previous, count, seen = GENESIS, 0, {GENESIS}
        try:
            records = self.records()
        except ValueError as exc:
            return Verification(False, 0, GENESIS, f"unreadable record: {exc}")
        for count, record in enumerate(records, 1):
            body = {k: v for k, v in record.items() if k != "hash"}
            if body.get("seq") != count - 1 or body.get("prev") != previous:
                return Verification(
                    False, count, previous, f"record {count - 1} does not follow the last one"
                )
            if not hmac.compare_digest(self._seal(body), str(record.get("hash"))):
                return Verification(False, count, previous, f"record {count - 1} was changed")
            previous = record["hash"]
            seen.add(previous)
        if expected_head and expected_head not in seen:
            return Verification(False, count, previous, "the expected head is missing: records were removed")
        return Verification(True, count, previous)
