"""The executor's list of keys it trusts, and what each key may authorize."""

from dataclasses import dataclass
from typing import Optional

from .keys import PublicKey


@dataclass(frozen=True)
class TrustedKey:
    public_key: PublicKey
    name: str
    actions: Optional[frozenset]  # None means any action this executor offers

    def allows(self, action: str) -> bool:
        return self.actions is None or action in self.actions


class TrustStore:
    def __init__(self):
        self._keys: dict[str, TrustedKey] = {}

    def add(self, public_key: PublicKey, name: str, actions: Optional[set] = None) -> None:
        allowed = None if actions is None else frozenset(actions)
        self._keys[public_key.key_id] = TrustedKey(public_key, name, allowed)

    def remove(self, key_id: str) -> None:
        self._keys.pop(key_id, None)

    def get(self, key_id: str) -> Optional[TrustedKey]:
        return self._keys.get(key_id)


class CombinedTrust:
    """Looks a key up in several places, for example a TrustStore and paired devices."""

    def __init__(self, *sources):
        self.sources = sources

    def get(self, key_id: str) -> Optional[TrustedKey]:
        for source in self.sources:
            found = source.get(key_id)
            if found is not None:
                return found
        return None
