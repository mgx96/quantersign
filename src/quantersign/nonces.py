"""Remember which nonces were used, so a signed intent works exactly once.

claim() returns True the first time it sees a nonce and False after that.
Nonces whose intent has expired are forgotten, because the executor refuses
expired intents anyway.
"""

import sqlite3
import threading


class MemoryNonceStore:
    """For tests and single-process demos. Forgets everything on restart."""

    def __init__(self):
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def claim(self, nonce: str, expires_at: int, now: int) -> bool:
        with self._lock:
            self._seen = {n: exp for n, exp in self._seen.items() if exp >= now}
            if nonce in self._seen:
                return False
            self._seen[nonce] = expires_at
            return True


class SqliteNonceStore:
    """Survives restarts and is safe when several processes share one file.

    The PRIMARY KEY makes the database itself refuse a second insert of the
    same nonce, so two requests racing each other cannot both win.
    """

    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
        )
        self._lock = threading.Lock()

    def claim(self, nonce: str, expires_at: int, now: int) -> bool:
        with self._lock:
            self._db.execute("DELETE FROM nonces WHERE expires_at < ?", (now,))
            try:
                self._db.execute("INSERT INTO nonces VALUES (?, ?)", (nonce, expires_at))
            except sqlite3.IntegrityError:
                return False
            return True
