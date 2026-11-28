"""Keys: the user's signing key and the public key executors trust."""

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from ._oqs import oqs
from .algorithms import DEFAULT_ALGORITHM, check_algorithm
from .intent import Intent
from .signed import SignedIntent


def key_id_for(algorithm: str, public_key: bytes) -> str:
    """A short name for a public key, derived from the key itself."""
    return hashlib.sha256(algorithm.encode() + b"\x00" + public_key).hexdigest()[:32]


@dataclass(frozen=True)
class PublicKey:
    algorithm: str
    key_bytes: bytes

    @property
    def key_id(self) -> str:
        return key_id_for(self.algorithm, self.key_bytes)

    def verify(self, message: bytes, signature: bytes) -> bool:
        with oqs.Signature(self.algorithm) as verifier:
            return verifier.verify(message, signature, self.key_bytes)

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "public_key": base64.b64encode(self.key_bytes).decode(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PublicKey":
        return cls(check_algorithm(data["algorithm"]), base64.b64decode(data["public_key"]))


class SigningKey:
    """Lives on the user's device. Never leaves it."""

    def __init__(self, algorithm: str, secret_key: bytes, public_key: bytes):
        self.algorithm = check_algorithm(algorithm)
        self._secret_key = secret_key
        self.public_key = PublicKey(self.algorithm, public_key)

    @classmethod
    def generate(cls, algorithm: str = DEFAULT_ALGORITHM) -> "SigningKey":
        with oqs.Signature(check_algorithm(algorithm)) as signer:
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
        return cls(algorithm, secret_key, public_key)

    @property
    def key_id(self) -> str:
        return self.public_key.key_id

    def sign(self, intent: Intent) -> SignedIntent:
        with oqs.Signature(self.algorithm, secret_key=self._secret_key) as signer:
            signature = signer.sign(intent.signing_bytes())
        return SignedIntent(intent, self.algorithm, self.key_id, signature)

    def save(self, path: str | os.PathLike) -> None:
        """Write the key to a file only this user can read.

        Fine for development. A real device would keep it in secure hardware.
        """
        data = {
            "algorithm": self.algorithm,
            "secret_key": base64.b64encode(self._secret_key).decode(),
            "public_key": base64.b64encode(self.public_key.key_bytes).decode(),
        }
        path = Path(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "SigningKey":
        data = json.loads(Path(path).read_text())
        return cls(
            data["algorithm"],
            base64.b64decode(data["secret_key"]),
            base64.b64decode(data["public_key"]),
        )
