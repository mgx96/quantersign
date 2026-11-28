"""The signed intent: what actually travels from the user to the executor.

It is plain JSON, so any agent can carry it across any number of hops.
Nobody in the middle can change it without breaking the signature.
"""

import base64
import json
from dataclasses import dataclass

from .intent import Intent


@dataclass(frozen=True)
class SignedIntent:
    intent: Intent
    algorithm: str
    key_id: str
    signature: bytes

    def to_json(self) -> str:
        return json.dumps(
            {
                "intent": self.intent.to_dict(),
                "algorithm": self.algorithm,
                "key_id": self.key_id,
                "signature": base64.b64encode(self.signature).decode(),
            }
        )

    @classmethod
    def from_json(cls, text: str) -> "SignedIntent":
        data = json.loads(text)
        if not isinstance(data, dict) or set(data) != {"intent", "algorithm", "key_id", "signature"}:
            raise ValueError("signed intent must have intent, algorithm, key_id and signature")
        if not isinstance(data["algorithm"], str) or not isinstance(data["key_id"], str):
            raise ValueError("algorithm and key_id must be strings")
        if not isinstance(data["signature"], str):
            raise ValueError("signature must be a base64 string")
        return cls(
            Intent.from_dict(data["intent"]),
            data["algorithm"],
            data["key_id"],
            base64.b64decode(data["signature"], validate=True),
        )
