"""The executor: the only code allowed to act, and it acts only on signed intents.

The agent never calls an action directly. It hands the executor a signed
intent, and the executor runs the action with the parameters from inside the
signature. So what runs is exactly what the user approved, nothing more.
"""

import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from .errors import Reason, Refused
from .intent import Intent
from .nonces import MemoryNonceStore
from .signed import SignedIntent
from .trust import TrustStore


class Executor:
    def __init__(
        self,
        audience: str,
        trust: TrustStore,
        nonces=None,
        max_lifetime_seconds: int = 900,
        clock_skew_seconds: int = 30,
        clock: Callable[[], float] = time.time,
    ):
        self.audience = audience
        self.trust = trust
        self.nonces = nonces if nonces is not None else MemoryNonceStore()
        self.max_lifetime = max_lifetime_seconds
        self.clock_skew = clock_skew_seconds
        self.clock = clock
        self._actions: dict[str, _Action] = {}

    def register(
        self,
        name: str,
        func: Optional[Callable[..., Any]] = None,
        check_params: Optional[Callable[[dict], None]] = None,
    ) -> None:
        """Register an action.

        check_params must raise ValueError or TypeError when parameters do not
        fit. If it is left out, the parameters must match func's arguments.
        """
        if check_params is None:
            if func is None:
                raise ValueError("give func, check_params, or both")
            check_params = _signature_check(func)
        self._actions[name] = _Action(func, check_params)

    def action(self, name: str):
        """Decorator form of register()."""

        def decorate(func):
            self.register(name, func)
            return func

        return decorate

    def check_params(self, action: str, params: dict) -> None:
        """Check parameters for an action before asking the user to sign them."""
        registered = self._actions.get(action)
        if registered is None:
            raise Refused(Reason.UNKNOWN_ACTION, action)
        try:
            registered.check_params(params)
        except (TypeError, ValueError) as e:
            raise Refused(Reason.BAD_PARAMS, str(e)) from None

    def verify(self, signed: SignedIntent | str) -> Intent:
        """Check everything. Return the intent if it may run, raise Refused if not."""
        if isinstance(signed, str):
            try:
                signed = SignedIntent.from_json(signed)
            except (ValueError, TypeError, KeyError) as e:
                raise Refused(Reason.MALFORMED, str(e)) from None
        if not isinstance(signed, SignedIntent):
            raise Refused(Reason.MALFORMED, "expected a signed intent")

        intent = signed.intent

        # 1. Who signed it? We only accept keys we were told to trust.
        trusted = self.trust.get(signed.key_id)
        if trusted is None:
            raise Refused(Reason.UNKNOWN_KEY, signed.key_id)

        # 2. The algorithm comes from our trust store, never from the envelope,
        #    so an attacker cannot pick a weaker algorithm for us.
        if signed.algorithm != trusted.public_key.algorithm:
            raise Refused(Reason.ALGORITHM_MISMATCH, signed.algorithm)

        # 3. Does the signature match these exact bytes?
        try:
            ok = trusted.public_key.verify(intent.signing_bytes(), signed.signature)
        except (TypeError, ValueError):
            ok = False
        if not ok:
            raise Refused(Reason.BAD_SIGNATURE)

        # 4. Was it meant for us?
        if intent.audience != self.audience:
            raise Refused(Reason.WRONG_AUDIENCE, intent.audience)

        # 5. Is it valid right now?
        now = int(self.clock())
        if intent.issued_at > now + self.clock_skew:
            raise Refused(Reason.NOT_YET_VALID)
        if now >= intent.expires_at:
            raise Refused(Reason.EXPIRED)
        if intent.expires_at - intent.issued_at > self.max_lifetime:
            raise Refused(Reason.LIFETIME_TOO_LONG)

        # 6. Is it an action we offer, and may this key authorize it?
        registered = self._actions.get(intent.action)
        if registered is None:
            raise Refused(Reason.UNKNOWN_ACTION, intent.action)
        if not trusted.allows(intent.action):
            raise Refused(Reason.ACTION_NOT_ALLOWED, f"{trusted.name} may not {intent.action}")

        # 7. Do the parameters fit the action exactly?
        try:
            registered.check_params(intent.params)
        except (TypeError, ValueError) as e:
            raise Refused(Reason.BAD_PARAMS, str(e)) from None

        # 8. Last, use up the nonce. Done last so a request that fails an
        #    earlier check does not burn it.
        if not self.nonces.claim(intent.nonce, intent.expires_at, now):
            raise Refused(Reason.REPLAYED, intent.nonce)

        return intent

    def run(self, signed: SignedIntent | str) -> Any:
        """Verify, then run the action with the signed parameters."""
        intent = self.verify(signed)
        func = self._actions[intent.action].func
        if func is None:
            raise RuntimeError(f"{intent.action} has no function to run, use verify() instead")
        return func(**intent.params)


@dataclass(frozen=True)
class _Action:
    func: Optional[Callable[..., Any]]
    check_params: Callable[[dict], None]


def _signature_check(func: Callable[..., Any]) -> Callable[[dict], None]:
    signature = inspect.signature(func)

    def check(params: dict) -> None:
        signature.bind(**params)

    return check
