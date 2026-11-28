"""Where an executor keeps mandates, revocations and daily spending.

The spending check and update happen in one database transaction, so two
requests arriving at the same moment cannot both squeeze under the limit.
"""

import sqlite3
import threading
import time
from typing import Optional

from .signed import SignedMandate


class MandateStore:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS mandates (
                id TEXT PRIMARY KEY, signed_json TEXT, revoked INTEGER NOT NULL DEFAULT 0, added_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS spend (
                mandate_id TEXT NOT NULL, day TEXT NOT NULL, total INTEGER NOT NULL, PRIMARY KEY (mandate_id, day));
            """
        )
        self._lock = threading.Lock()

    def add(self, signed: SignedMandate) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO mandates (id, signed_json, revoked, added_at) VALUES (?, ?, 0, ?) "
                "ON CONFLICT(id) DO UPDATE SET signed_json = excluded.signed_json",
                (signed.id, signed.to_json(), int(time.time())),
            )

    def revoke(self, mandate_id: str) -> None:
        """Works for mandates this store has never seen too, such as ones carried by agents."""
        with self._lock:
            self._db.execute(
                "INSERT INTO mandates (id, signed_json, revoked, added_at) VALUES (?, NULL, 1, ?) "
                "ON CONFLICT(id) DO UPDATE SET revoked = 1",
                (mandate_id, int(time.time())),
            )

    def is_revoked(self, mandate_id: str) -> bool:
        with self._lock:
            row = self._db.execute("SELECT revoked FROM mandates WHERE id = ?", (mandate_id,)).fetchone()
        return bool(row and row[0])

    def active(self, audience: str, now: Optional[int] = None) -> list[SignedMandate]:
        now = int(time.time()) if now is None else now
        with self._lock:
            rows = self._db.execute(
                "SELECT signed_json FROM mandates WHERE revoked = 0 AND signed_json IS NOT NULL ORDER BY added_at"
            ).fetchall()
        found = [SignedMandate.from_json(r[0]) for r in rows]
        return [m for m in found if m.mandate.audience == audience and m.mandate.issued_at <= now < m.mandate.expires_at]

    def all(self) -> list[tuple[SignedMandate, bool]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT signed_json, revoked FROM mandates WHERE signed_json IS NOT NULL ORDER BY added_at"
            ).fetchall()
        return [(SignedMandate.from_json(j), bool(r)) for j, r in rows]

    def spent(self, mandate_id: str, day: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT total FROM spend WHERE mandate_id = ? AND day = ?", (mandate_id, day)
            ).fetchone()
        return row[0] if row else 0

    def spend(self, mandate_id: str, day: str, amount: int, limit: int) -> bool:
        """Add amount to today's total if it stays within limit. Returns False if it would not."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT total FROM spend WHERE mandate_id = ? AND day = ?", (mandate_id, day)
                ).fetchone()
                total = row[0] if row else 0
                if total + amount > limit:
                    self._db.execute("ROLLBACK")
                    return False
                self._db.execute(
                    "INSERT INTO spend VALUES (?, ?, ?) ON CONFLICT(mandate_id, day) DO UPDATE SET total = ?",
                    (mandate_id, day, total + amount, total + amount),
                )
                self._db.execute("COMMIT")
                return True
            except Exception:
                self._db.execute("ROLLBACK")
                raise
