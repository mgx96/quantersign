"""The executor: the only code allowed to act, and it acts only on signed intents.

The agent never calls an action directly. It hands the executor a signed
intent, and the executor runs the action with the parameters from inside the
signature. So what runs is exactly what was authorized, nothing more.

An intent can be authorized in two ways:

1. Signed by the user, for this one action.
2. Covered by a mandate the user signed earlier, a standing permission with
   limits. Either an agent named in the mandate signs the intent and carries
   the mandate along, or the gateway itself applies one of its stored mandates.

Agents that pass an intent along may add countersignatures. They authorize
nothing; they record who handled it, and every one of them must check out.
"""

import inspect
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .algorithms import SUPPORTED_ALGORITHMS
from .errors import Reason, Refused
from .intent import Intent
from .keys import PublicKey
from .mandate import RuleViolation
from .mandate_store import MandateStore
from .nonces import MemoryNonceStore
from .signed import SignedIntent, SignedMandate
from .trust import TrustedKey


class Executor:
    def __init__(
        self,
        audience: str,
        trust,
        nonces=None,
        mandates: Optional[MandateStore] = None,
        audit=None,
        max_lifetime_seconds: int = 900,
        max_mandate_days: int = 90,
        clock_skew_seconds: int = 30,
        clock: Callable[[], float] = time.time,
    ):
        self.audience = audience
        self.trust = trust
        self.nonces = nonces if nonces is not None else MemoryNonceStore()
        self.mandates = mandates if mandates is not None else MandateStore()
        self.audit = audit
        self.max_lifetime = max_lifetime_seconds
        self.max_mandate_seconds = max_mandate_days * 86400
        self.clock_skew = clock_skew_seconds
        self.clock = clock
        self._actions: dict[str, _Action] = {}

    # --- registering actions ----------------------------------------------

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

    # --- the checks ---------------------------------------------------------

    def verify(self, signed: SignedIntent | str) -> Intent:
        """Check a signed intent. Return it if it may run, raise Refused if not."""
        return self._audited(lambda: self._verify(signed), signed)

    def verify_under_mandate(self, intent: Intent, mandate: SignedMandate) -> Intent:
        """For the gateway: run an unsigned call because one of its stored mandates covers it."""
        return self._audited(lambda: self._verify_under_mandate(intent, mandate), intent, mandate)

    def run(self, signed: SignedIntent | str) -> Any:
        """Verify, then run the action with the signed parameters."""
        intent = self.verify(signed)
        func = self._actions[intent.action].func
        if func is None:
            raise RuntimeError(f"{intent.action} has no function to run, use verify() instead")
        return func(**intent.params)

    def _verify(self, signed: SignedIntent | str) -> Intent:
        if isinstance(signed, str):
            try:
                signed = SignedIntent.from_json(signed)
            except (ValueError, TypeError, KeyError) as e:
                raise Refused(Reason.MALFORMED, str(e)) from None
        if not isinstance(signed, SignedIntent):
            raise Refused(Reason.MALFORMED, "expected a signed intent")

        if signed.mandate is None:
            # Path 1: the user signed this exact intent.
            authority = self._check_user_signature(
                signed.key_id, signed.algorithm, signed.intent.signing_bytes(), signed.signature, Reason.BAD_SIGNATURE
            )
        else:
            # Path 2: an agent signed it, under a mandate the user signed.
            authority = self._check_mandate(signed.mandate)
            delegate = signed.mandate.mandate.delegate
            if delegate is None:
                raise Refused(Reason.DELEGATE_MISMATCH, "this mandate names no agent, so no agent may sign under it")
            agent_key = PublicKey.from_dict(delegate)
            if signed.key_id != agent_key.key_id or signed.algorithm != agent_key.algorithm:
                raise Refused(Reason.DELEGATE_MISMATCH, "signed by a different agent than the mandate names")
            if not _verifies(agent_key, signed.intent.signing_bytes(), signed.signature):
                raise Refused(Reason.BAD_SIGNATURE)

        self._check_countersignatures(signed)
        return self._check_and_consume(signed.intent, authority, signed.mandate)

    def _verify_under_mandate(self, intent: Intent, mandate: SignedMandate) -> Intent:
        authority = self._check_mandate(mandate)
        if mandate.mandate.delegate is not None:
            raise Refused(Reason.DELEGATE_MISMATCH, "this mandate is only for the agent it names")
        return self._check_and_consume(intent, authority, mandate)

    def _check_user_signature(self, key_id, algorithm, message, signature, failure: Reason) -> TrustedKey:
        # Who signed it? We only accept keys we were told to trust.
        trusted = self.trust.get(key_id)
        if trusted is None:
            raise Refused(Reason.UNKNOWN_KEY, key_id)
        # The algorithm comes from our trust store, never from the message,
        # so an attacker cannot pick a weaker algorithm for us.
        if algorithm != trusted.public_key.algorithm:
            raise Refused(Reason.ALGORITHM_MISMATCH, algorithm)
        if not _verifies(trusted.public_key, message, signature):
            raise Refused(failure)
        return trusted

    def _check_mandate(self, signed: SignedMandate) -> TrustedKey:
        trusted = self._check_user_signature(
            signed.key_id, signed.algorithm, signed.mandate.signing_bytes(), signed.signature, Reason.BAD_MANDATE
        )
        mandate = signed.mandate
        if mandate.audience != self.audience:
            raise Refused(Reason.WRONG_AUDIENCE, f"mandate is for {mandate.audience}")
        now = int(self.clock())
        if mandate.issued_at > now + self.clock_skew or now >= mandate.expires_at:
            raise Refused(Reason.MANDATE_EXPIRED)
        if mandate.expires_at - mandate.issued_at > self.max_mandate_seconds:
            raise Refused(Reason.MANDATE_TOO_LONG)
        if self.mandates.is_revoked(signed.id):
            raise Refused(Reason.MANDATE_REVOKED, signed.id)
        return trusted

    def _check_countersignatures(self, signed: SignedIntent) -> None:
        for position, note in enumerate(signed.countersignatures):
            if note.algorithm not in SUPPORTED_ALGORITHMS:
                raise Refused(Reason.BAD_COUNTERSIGNATURE, f"hop {position + 1}: unsupported algorithm")
            if not _verifies(PublicKey(note.algorithm, note.public_key),
                             signed.countersign_bytes(position), note.signature):
                raise Refused(Reason.BAD_COUNTERSIGNATURE, f"hop {position + 1}")

    def _check_and_consume(self, intent: Intent, authority: TrustedKey, mandate: Optional[SignedMandate]) -> Intent:
        # Was it meant for us?
        if intent.audience != self.audience:
            raise Refused(Reason.WRONG_AUDIENCE, intent.audience)

        # Is it valid right now?
        now = int(self.clock())
        if intent.issued_at > now + self.clock_skew:
            raise Refused(Reason.NOT_YET_VALID)
        if now >= intent.expires_at:
            raise Refused(Reason.EXPIRED)
        if intent.expires_at - intent.issued_at > self.max_lifetime:
            raise Refused(Reason.LIFETIME_TOO_LONG)

        # Is it an action we offer, may this key authorize it, and do the parameters fit?
        if intent.action not in self._actions:
            raise Refused(Reason.UNKNOWN_ACTION, intent.action)
        if not authority.allows(intent.action):
            raise Refused(Reason.ACTION_NOT_ALLOWED, f"{authority.name} may not {intent.action}")
        self.check_params(intent.action, intent.params)

        # Under a mandate: does it fit the rules?
        spend = None
        if mandate is not None:
            try:
                spend = mandate.mandate.check(intent.action, intent.params)
            except RuleViolation as e:
                raise Refused(Reason.OUTSIDE_MANDATE, str(e)) from None

        # Use up the nonce. Done after every read-only check, so a request that
        # fails one of those does not burn it.
        if not self.nonces.claim(intent.nonce, intent.expires_at, now):
            raise Refused(Reason.REPLAYED, intent.nonce)

        # Count it against today's budget (UTC days).
        if spend is not None:
            _, amount = spend
            limit = mandate.mandate.actions[intent.action]["daily_budget"]["max"]
            day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
            if not self.mandates.spend(mandate.id, day, amount, limit):
                raise Refused(Reason.BUDGET_EXCEEDED, f"daily budget of {limit} for mandate {mandate.id}")

        return intent

    def _audited(self, check, subject, mandate: Optional[SignedMandate] = None) -> Intent:
        try:
            intent = check()
        except Refused as e:
            if self.audit is not None:
                self.audit.record({"decision": "refused", "reason": e.reason.value, "detail": e.detail,
                                   **_describe(subject, mandate)})
            raise
        if self.audit is not None:
            self.audit.record({"decision": "accepted", **_describe(subject, mandate)})
        return intent


@dataclass(frozen=True)
class _Action:
    func: Optional[Callable[..., Any]]
    check_params: Callable[[dict], None]


def _signature_check(func: Callable[..., Any]) -> Callable[[dict], None]:
    signature = inspect.signature(func)

    def check(params: dict) -> None:
        signature.bind(**params)

    return check


def _verifies(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    try:
        return public_key.verify(message, signature)
    except (TypeError, ValueError):
        return False


def _describe(subject, mandate: Optional[SignedMandate]) -> dict:
    """What the audit log keeps about a decision."""
    if isinstance(subject, SignedIntent):
        entry = {"intent_id": subject.id, "action": subject.intent.action, "params": subject.intent.params,
                 "signed_intent": subject.to_dict(),
                 "hops": [_key_id(c) for c in subject.countersignatures]}
        if subject.mandate is not None:
            entry["mandate_id"] = subject.mandate.id
        return entry
    if isinstance(subject, Intent):
        entry = {"intent_id": subject.id, "action": subject.action, "params": subject.params,
                 "intent": subject.to_dict()}
        if mandate is not None:
            entry["mandate_id"] = mandate.id
            entry["signed_mandate"] = mandate.to_dict()
        return entry
    return {"raw": str(subject)[:2000]}


def _key_id(note) -> str:
    return PublicKey(note.algorithm, note.public_key).key_id
