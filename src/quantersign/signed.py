"""Signed objects: what actually travels between the user, agents and executors.

They are plain JSON, so any agent can carry them across any number of hops.
Nobody in the middle can change them without breaking a signature.

SignedIntent   one action, signed by the user
               or by an agent acting under a mandate (then the mandate rides along)
               plus optional countersignatures from each agent that passed it on
SignedMandate  a standing permission, signed by the user
"""

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional

from .canonical import canonical_bytes
from .intent import Intent
from .mandate import Mandate

COUNTERSIGN_DOMAIN = b"quantersign/1 countersignature\x00"


@dataclass(frozen=True)
class SignedMandate:
    mandate: Mandate
    algorithm: str
    key_id: str
    signature: bytes

    @property
    def id(self) -> str:
        return self.mandate.id

    def to_dict(self) -> dict:
        return {
            "mandate": self.mandate.to_dict(),
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "signature": _b64(self.signature),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data) -> "SignedMandate":
        _expect(data, {"mandate", "algorithm", "key_id", "signature"}, "signed mandate")
        return cls(Mandate.from_dict(data["mandate"]), _str(data, "algorithm"), _str(data, "key_id"),
                   _unb64(data["signature"]))

    @classmethod
    def from_json(cls, text: str) -> "SignedMandate":
        return cls.from_dict(json.loads(text))


@dataclass(frozen=True)
class Countersignature:
    """An agent's signed note: "I passed this intent on." For the audit trail.

    It covers the intent and every countersignature before it, so the order of
    hops cannot be rearranged or trimmed in the middle without detection.
    """

    algorithm: str
    public_key: bytes
    signature: bytes

    def to_dict(self) -> dict:
        return {"algorithm": self.algorithm, "public_key": _b64(self.public_key), "signature": _b64(self.signature)}

    @classmethod
    def from_dict(cls, data) -> "Countersignature":
        _expect(data, {"algorithm", "public_key", "signature"}, "countersignature")
        return cls(_str(data, "algorithm"), _unb64(data["public_key"]), _unb64(data["signature"]))


@dataclass(frozen=True)
class SignedIntent:
    intent: Intent
    algorithm: str
    key_id: str
    signature: bytes
    mandate: Optional[SignedMandate] = None
    countersignatures: tuple = field(default_factory=tuple)

    @property
    def id(self) -> str:
        return self.intent.id

    def countersign_bytes(self, upto: int) -> bytes:
        """What the countersignature at position `upto` signs: this intent plus all earlier hops."""
        earlier = [c.to_dict() for c in self.countersignatures[:upto]]
        digest = hashlib.sha256(
            self.intent.signing_bytes() + self.signature + canonical_bytes(earlier)
        ).digest()
        return COUNTERSIGN_DOMAIN + digest

    def to_dict(self) -> dict:
        data = {
            "intent": self.intent.to_dict(),
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "signature": _b64(self.signature),
        }
        if self.mandate is not None:
            data["mandate"] = self.mandate.to_dict()
        if self.countersignatures:
            data["countersignatures"] = [c.to_dict() for c in self.countersignatures]
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, text: str) -> "SignedIntent":
        data = json.loads(text)
        required = {"intent", "algorithm", "key_id", "signature"}
        if not isinstance(data, dict) or not required <= set(data) <= required | {"mandate", "countersignatures"}:
            raise ValueError("signed intent must have intent, algorithm, key_id, signature, "
                             "and may have mandate and countersignatures")
        countersignatures = data.get("countersignatures", [])
        if not isinstance(countersignatures, list):
            raise ValueError("countersignatures must be a list")
        return cls(
            Intent.from_dict(data["intent"]),
            _str(data, "algorithm"),
            _str(data, "key_id"),
            _unb64(data["signature"]),
            SignedMandate.from_dict(data["mandate"]) if "mandate" in data else None,
            tuple(Countersignature.from_dict(c) for c in countersignatures),
        )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(value) -> bytes:
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    return base64.b64decode(value, validate=True)


def _str(data: dict, name: str) -> str:
    if not isinstance(data[name], str):
        raise ValueError(f"{name} must be a string")
    return data[name]


def _expect(data, fields: set, what: str) -> None:
    if not isinstance(data, dict) or set(data) != fields:
        raise ValueError(f"{what} must have exactly " + ", ".join(sorted(fields)))
