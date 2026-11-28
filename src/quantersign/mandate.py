"""Mandates: standing permissions you sign once.

A single approval covers one exact action. A mandate covers a whole family of
actions, inside limits you choose:

    bank.transfer
        to        one of  City Power, Acme Rentals
        currency  equals  USD
        amount    at most 20000      ($200.00 each)
        budget    at most 50000 per day for amount   ($500.00 per day)
    valid for 30 days, only at the executor "demo-bank-gateway"

Rules are deny-by-default: every parameter of an action must be named in the
rule, or the action does not fit. Use {"any": true} to allow any value on
purpose.

A mandate is signed with its own domain label, different from single intents,
so a signature on one can never be passed off as the other.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from .canonical import canonical_bytes
from .intent import VERSION

MANDATE_DOMAIN = b"quantersign/1 mandate\x00"

_FIELDS = {"version", "kind", "audience", "delegate", "actions", "nonce", "issued_at", "expires_at"}
_CONSTRAINTS = {"any", "equals", "one_of", "max", "min"}


class RuleViolation(ValueError):
    """An action does not fit inside a mandate."""


@dataclass(frozen=True)
class Mandate:
    audience: str          # the executor this mandate is for
    actions: dict          # action name -> {"params": {...}, "daily_budget": {...}}
    delegate: Optional[dict]  # None: any caller of that executor. Or {"algorithm", "public_key"} of one agent.
    nonce: str
    issued_at: int
    expires_at: int
    version: str = field(default=VERSION)
    kind: str = field(default="mandate")

    @classmethod
    def create(
        cls,
        audience: str,
        actions: dict,
        days: int = 30,
        delegate: Optional[dict] = None,
        now: Optional[int] = None,
    ) -> "Mandate":
        issued = int(time.time() if now is None else now)
        mandate = cls(
            audience=audience,
            actions=actions,
            delegate=delegate,
            nonce=secrets.token_hex(16),
            issued_at=issued,
            expires_at=issued + days * 86400,
        )
        mandate.validate()
        return mandate

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "kind": self.kind,
            "audience": self.audience,
            "delegate": self.delegate,
            "actions": self.actions,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Mandate":
        if not isinstance(data, dict) or set(data) != _FIELDS:
            raise ValueError("mandate must have exactly the fields " + ", ".join(sorted(_FIELDS)))
        mandate = cls(**data)
        mandate.validate()
        return mandate

    def validate(self) -> None:
        """Refuse mandates whose rules are malformed, before anyone signs them."""
        if self.version != VERSION or self.kind != "mandate":
            raise ValueError("not a quantersign/1 mandate")
        if not isinstance(self.audience, str) or not self.audience:
            raise ValueError("audience must be a non-empty string")
        for name in ("issued_at", "expires_at"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be an integer")
        if self.expires_at <= self.issued_at:
            raise ValueError("a mandate must expire after it is issued")
        if self.delegate is not None:
            if not isinstance(self.delegate, dict) or set(self.delegate) != {"algorithm", "public_key"}:
                raise ValueError("delegate must be null or {algorithm, public_key}")
            from .algorithms import check_algorithm

            check_algorithm(str(self.delegate["algorithm"]))
            try:
                base64.b64decode(str(self.delegate["public_key"]), validate=True)
            except ValueError:
                raise ValueError("delegate public_key must be base64") from None
        if not isinstance(self.actions, dict) or not self.actions:
            raise ValueError("a mandate must allow at least one action")
        for action, rule in self.actions.items():
            _validate_rule(action, rule)
        canonical_bytes(self.to_dict())  # no floats or other values a signature cannot cover

    def signing_bytes(self) -> bytes:
        return MANDATE_DOMAIN + canonical_bytes(self.to_dict())

    @property
    def id(self) -> str:
        return hashlib.sha256(self.signing_bytes()).hexdigest()[:16]

    def check(self, action: str, params: dict) -> Optional[tuple[str, int]]:
        """Raise RuleViolation unless the action fits.

        Returns (budget param, amount) when the action spends from a daily
        budget, so the executor can add it to today's total.
        """
        rule = self.actions.get(action)
        if rule is None:
            raise RuleViolation(f"the mandate does not cover {action}")
        constraints = rule["params"]
        extra = set(params) - set(constraints)
        if extra:
            raise RuleViolation(f"the mandate says nothing about {', '.join(sorted(extra))}")
        for name, constraint in constraints.items():
            if name not in params:
                raise RuleViolation(f"{name} is missing")
            _check_constraint(name, params[name], constraint)
        budget = rule.get("daily_budget")
        if budget is None:
            return None
        amount = params.get(budget["param"])
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0:
            raise RuleViolation(f"{budget['param']} must be a non-negative integer to count against the budget")
        return budget["param"], amount


def _validate_rule(action: str, rule: Any) -> None:
    if not isinstance(action, str) or not action:
        raise ValueError("action names must be non-empty strings")
    if not isinstance(rule, dict) or not set(rule) <= {"params", "daily_budget"} or "params" not in rule:
        raise ValueError(f"rule for {action} must have params and may have daily_budget")
    if not isinstance(rule["params"], dict):
        raise ValueError(f"params for {action} must be an object")
    for name, constraint in rule["params"].items():
        if not isinstance(constraint, dict) or not constraint or not set(constraint) <= _CONSTRAINTS:
            raise ValueError(f"{action}.{name}: use any, equals, one_of, max or min")
        if "any" in constraint and (constraint != {"any": True}):
            raise ValueError(f"{action}.{name}: any must be alone and true")
        if "one_of" in constraint and not isinstance(constraint["one_of"], list):
            raise ValueError(f"{action}.{name}: one_of must be a list")
        for bound in ("max", "min"):
            if bound in constraint and (not isinstance(constraint[bound], int) or isinstance(constraint[bound], bool)):
                raise ValueError(f"{action}.{name}: {bound} must be an integer")
    budget = rule.get("daily_budget")
    if budget is not None:
        if not isinstance(budget, dict) or set(budget) != {"param", "max"}:
            raise ValueError(f"daily_budget for {action} must be {{param, max}}")
        if budget["param"] not in rule["params"]:
            raise ValueError(f"daily_budget for {action} counts a parameter the rule does not name")
        if not isinstance(budget["max"], int) or isinstance(budget["max"], bool) or budget["max"] < 0:
            raise ValueError(f"daily_budget max for {action} must be a non-negative integer")


def _check_constraint(name: str, value: Any, constraint: dict) -> None:
    if constraint.get("any"):
        return
    if "equals" in constraint and not _same(value, constraint["equals"]):
        raise RuleViolation(f"{name} must be {constraint['equals']!r}")
    if "one_of" in constraint and not any(_same(value, option) for option in constraint["one_of"]):
        raise RuleViolation(f"{name} must be one of {constraint['one_of']!r}")
    for bound in ("max", "min"):
        if bound in constraint:
            if not isinstance(value, int) or isinstance(value, bool):
                raise RuleViolation(f"{name} must be an integer")
            if bound == "max" and value > constraint["max"]:
                raise RuleViolation(f"{name} is above the limit of {constraint['max']}")
            if bound == "min" and value < constraint["min"]:
                raise RuleViolation(f"{name} is below the minimum of {constraint['min']}")


def _same(a: Any, b: Any) -> bool:
    """Equal and of the same type, so True never passes for 1."""
    return canonical_bytes(a) == canonical_bytes(b)
