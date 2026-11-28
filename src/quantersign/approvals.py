"""The approval queue: where proposed intents wait for the user.

The gateway puts an intent here when an agent asks for a guarded action. The
approver (for now the `quantersign approve` command, later a phone app) reads
it, shows it to the user, and stores the signed intent back.

The queue itself is not trusted. Whatever comes out of it is verified against
the user's public key before anything runs, so someone who edits this file
can block approvals but never fake one.
"""

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional

from .intent import Intent
from .signed import SignedIntent

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"


@dataclass(frozen=True)
class Request:
    intent: Intent
    status: str
    signed: Optional[SignedIntent]
    created_at: int


class ApprovalQueue:
    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS approvals (
                   id TEXT PRIMARY KEY,
                   intent_json TEXT NOT NULL,
                   status TEXT NOT NULL,
                   signed_json TEXT,
                   created_at INTEGER NOT NULL
               )"""
        )
        self._lock = threading.Lock()

    def submit(self, intent: Intent) -> str:
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO approvals VALUES (?, ?, ?, NULL, ?)",
                (intent.id, _intent_json(intent), PENDING, int(time.time())),
            )
        return intent.id

    def get(self, request_id: str) -> Optional[Request]:
        with self._lock:
            row = self._db.execute(
                "SELECT intent_json, status, signed_json, created_at FROM approvals WHERE id = ?",
                (request_id,),
            ).fetchone()
        return None if row is None else _to_request(row)

    def pending(self) -> list[Request]:
        with self._lock:
            rows = self._db.execute(
                "SELECT intent_json, status, signed_json, created_at FROM approvals "
                "WHERE status = ? ORDER BY created_at",
                (PENDING,),
            ).fetchall()
        return [_to_request(r) for r in rows]

    def approve(self, signed: SignedIntent) -> None:
        self._decide(signed.intent.id, APPROVED, signed.to_json())

    def reject(self, request_id: str) -> None:
        self._decide(request_id, REJECTED, None)

    def _decide(self, request_id: str, status: str, signed_json: Optional[str]) -> None:
        with self._lock:
            cursor = self._db.execute(
                "UPDATE approvals SET status = ?, signed_json = ? WHERE id = ? AND status = ?",
                (status, signed_json, request_id, PENDING),
            )
        if cursor.rowcount != 1:
            raise KeyError(f"no pending request {request_id}")


def _intent_json(intent: Intent) -> str:
    return json.dumps(intent.to_dict())


def _to_request(row) -> Request:
    intent_json, status, signed_json, created_at = row
    return Request(
        intent=Intent.from_dict(json.loads(intent_json)),
        status=status,
        signed=SignedIntent.from_json(signed_json) if signed_json else None,
        created_at=created_at,
    )
