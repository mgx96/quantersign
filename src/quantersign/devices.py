"""Paired approver devices (your phone), and how they prove who they are.

Pairing, step by step:
1. On the computer, `quantersign pair` makes a one-time code and shows it as a QR code.
2. The phone app scans it, creates its key inside the Secure Enclave, and sends
   the public key plus the code. It gets back a device token.
3. Both screens show the key's fingerprint. If they match, you confirm on the
   computer. Only then does the gateway trust that key.

The fingerprint check is what stops someone else on your Wi-Fi from racing
your phone and pairing their own key with your code.

The device token only lets the phone fetch pending requests and send
answers. It cannot approve anything by itself: every approval is checked
against the phone's public key.
"""

import hashlib
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional

from .keys import PublicKey
from .trust import TrustedKey

UNCONFIRMED = "unconfirmed"
CONFIRMED = "confirmed"


class PairingError(Exception):
    pass


@dataclass(frozen=True)
class Device:
    key_id: str
    name: str
    public_key: PublicKey
    status: str
    created_at: int
    pairing_code_hash: str


def fingerprint(key_id: str) -> str:
    """The key id in groups of four, easy to compare by eye."""
    return " ".join(key_id[i : i + 4] for i in range(0, len(key_id), 4))


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class DeviceRegistry:
    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS pairing_codes (
                code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS devices (
                key_id TEXT PRIMARY KEY, name TEXT NOT NULL, algorithm TEXT NOT NULL,
                public_key BLOB NOT NULL, token_hash TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
                created_at INTEGER NOT NULL, pairing_code_hash TEXT NOT NULL);
            """
        )
        self._lock = threading.Lock()

    # --- pairing ----------------------------------------------------------

    def new_pairing_code(self, ttl_seconds: int = 600) -> str:
        code = secrets.token_urlsafe(12)
        with self._lock:
            self._db.execute(
                "INSERT INTO pairing_codes VALUES (?, ?, 0)", (_hash(code), int(time.time()) + ttl_seconds)
            )
        return code

    def claim(self, code: str, name: str, public_key: PublicKey) -> str:
        """Called by the phone. Returns its device token."""
        code_hash = _hash(code)
        token = secrets.token_urlsafe(32)
        with self._lock:
            row = self._db.execute(
                "SELECT expires_at, used FROM pairing_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
            if row is None or row[1] or row[0] < time.time():
                raise PairingError("pairing code is unknown, used or expired")
            self._db.execute("UPDATE pairing_codes SET used = 1 WHERE code_hash = ?", (code_hash,))
            try:
                self._db.execute(
                    "INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        public_key.key_id,
                        name[:64],
                        public_key.algorithm,
                        public_key.key_bytes,
                        _hash(token),
                        UNCONFIRMED,
                        int(time.time()),
                        code_hash,
                    ),
                )
            except sqlite3.IntegrityError:
                raise PairingError("this key is already paired") from None
        return token

    def claimed_with(self, code: str) -> Optional[Device]:
        """The device that used this pairing code, if any."""
        return self._one("WHERE pairing_code_hash = ?", (_hash(code),))

    def confirm(self, key_id: str) -> None:
        with self._lock:
            self._db.execute("UPDATE devices SET status = ? WHERE key_id = ?", (CONFIRMED, key_id))

    def remove(self, key_id: str) -> bool:
        with self._lock:
            return self._db.execute("DELETE FROM devices WHERE key_id = ?", (key_id,)).rowcount == 1

    # --- lookups ----------------------------------------------------------

    def devices(self) -> list[Device]:
        return self._many("ORDER BY created_at", ())

    def authenticate(self, token: str) -> Optional[Device]:
        # Only the hash of each token is stored, so a stolen database
        # does not give anyone a working token.
        return self._one("WHERE token_hash = ?", (_hash(token),))

    def get(self, key_id: str) -> Optional[TrustedKey]:
        """TrustStore-style lookup: only confirmed devices are trusted."""
        device = self._one("WHERE key_id = ?", (key_id,))
        if device is None or device.status != CONFIRMED:
            return None
        return TrustedKey(device.public_key, device.name, None)

    def _one(self, where: str, args: tuple) -> Optional[Device]:
        found = self._many(where, args)
        return found[0] if found else None

    def _many(self, where: str, args: tuple) -> list[Device]:
        with self._lock:
            rows = self._db.execute(
                "SELECT key_id, name, algorithm, public_key, status, created_at, pairing_code_hash "
                f"FROM devices {where}",
                args,
            ).fetchall()
        return [
            Device(key_id, name, PublicKey(alg, bytes(pk)), status, created, code_hash)
            for key_id, name, alg, pk, status, created, code_hash in rows
        ]
