"""The approval queue: where proposals wait for the user.

Two kinds of proposal wait here:
- an intent: one exact action, from the gateway when an agent asks for it
- a mandate: a standing permission with limits, from `quantersign mandate propose`

The approver (the phone or Mac app, or `quantersign approve`) shows each one,
and stores the signed version back.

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
from .mandate import Mandate
from .signed import SignedIntent, SignedMandate

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"

INTENT = "intent"
MANDATE = "mandate"


@dataclass(frozen=True)
class Request:
    kind: str
    intent: Optional[Intent]
    mandate: Optional[Mandate]
    status: str
    signed: Optional[SignedIntent | SignedMandate]
    created_at: int

    @property
    def id(self) -> str:
        return (self.intent or self.mandate).id

    @property
    def item(self) -> Intent | Mandate:
        return self.intent or self.mandate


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
        columns = {row[1] for row in self._db.execute("PRAGMA table_info(approvals)")}
        if "kind" not in columns:
            self._db.execute(f"ALTER TABLE approvals ADD COLUMN kind TEXT NOT NULL DEFAULT '{INTENT}'")
        self._lock = threading.Lock()

    def submit(self, item: Intent | Mandate) -> str:
        kind = MANDATE if isinstance(item, Mandate) else INTENT
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO approvals (id, intent_json, status, signed_json, created_at, kind) "
                "VALUES (?, ?, ?, NULL, ?, ?)",
                (item.id, json.dumps(item.to_dict()), PENDING, int(time.time()), kind),
            )
        return item.id

    def get(self, request_id: str) -> Optional[Request]:
        rows = self._select("WHERE id = ?", (request_id,))
        return rows[0] if rows else None

    def pending(self) -> list[Request]:
        return self._select("WHERE status = ? ORDER BY created_at", (PENDING,))

    def approve(self, signed: SignedIntent | SignedMandate) -> None:
        self._decide(signed.id, APPROVED, signed.to_json())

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

    def _select(self, where: str, args: tuple) -> list[Request]:
        with self._lock:
            rows = self._db.execute(
                f"SELECT kind, intent_json, status, signed_json, created_at FROM approvals {where}", args
            ).fetchall()
        return [_to_request(r) for r in rows]


def _to_request(row) -> Request:
    kind, item_json, status, signed_json, created_at = row
    data = json.loads(item_json)
    if kind == MANDATE:
        signed = SignedMandate.from_json(signed_json) if signed_json else None
        return Request(kind, None, Mandate.from_dict(data), status, signed, created_at)
    signed = SignedIntent.from_json(signed_json) if signed_json else None
    return Request(kind, Intent.from_dict(data), None, status, signed, created_at)
