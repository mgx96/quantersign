"""The intent: a structured description of one action the user approves.

The agent proposes it. The user's device signs it. The executor checks it.
"""

import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from .canonical import canonical_bytes

VERSION = "quantersign/1"

# Domain separation: these bytes go in front of every signed intent, so a
# Quantersign signature can never be mistaken for a signature on anything
# else the same key might sign (the same idea as EIP-712's domain).
DOMAIN = b"quantersign/1 intent\x00"

_FIELDS = {"version", "action", "params", "audience", "nonce", "issued_at", "expires_at"}


@dataclass(frozen=True)
class Intent:
    action: str        # what to do, for example "payments.transfer"
    params: dict       # the exact parameters, for example {"amount": 10000, "to": "..."}
    audience: str      # which executor may run it, so it cannot be replayed elsewhere
    nonce: str         # random, single use, so it cannot be replayed at all
    issued_at: int     # unix seconds
    expires_at: int    # unix seconds
    version: str = field(default=VERSION)

    @classmethod
    def create(
        cls,
        action: str,
        params: dict,
        audience: str,
        ttl_seconds: int = 300,
        now: Optional[int] = None,
    ) -> "Intent":
        issued = int(time.time() if now is None else now)
        intent = cls(
            action=action,
            params=params,
            audience=audience,
            nonce=secrets.token_hex(16),
            issued_at=issued,
            expires_at=issued + ttl_seconds,
        )
        intent.signing_bytes()  # fail early on floats or other unsupported values
        return intent

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "action": self.action,
            "params": self.params,
            "audience": self.audience,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Intent":
        if not isinstance(data, dict) or set(data) != _FIELDS:
            raise ValueError("intent must have exactly the fields " + ", ".join(sorted(_FIELDS)))
        if data["version"] != VERSION:
            raise ValueError(f"unsupported intent version {data['version']!r}")
        for name in ("action", "audience", "nonce"):
            if not isinstance(data[name], str) or not data[name]:
                raise ValueError(f"{name} must be a non-empty string")
        for name in ("issued_at", "expires_at"):
            if not isinstance(data[name], int) or isinstance(data[name], bool):
                raise ValueError(f"{name} must be an integer")
        if not isinstance(data["params"], dict):
            raise ValueError("params must be an object")
        return cls(**data)

    def signing_bytes(self) -> bytes:
        """The exact bytes the user's key signs."""
        return DOMAIN + canonical_bytes(self.to_dict())

    @property
    def id(self) -> str:
        """A short fingerprint of this intent, handy for logs and receipts."""
        return hashlib.sha256(self.signing_bytes()).hexdigest()[:16]
