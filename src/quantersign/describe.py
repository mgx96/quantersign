"""Show an intent or a mandate the way a person should read it before signing."""

import time
from datetime import datetime, timezone

from .intent import Intent
from .mandate import Mandate


def usd(cents: int) -> str:
    sign = "-" if cents < 0 else ""
    cents = abs(cents)
    return f"{sign}${cents // 100:,}.{cents % 100:02d} USD"


def describe(intent: Intent, now: float | None = None) -> str:
    now = time.time() if now is None else now
    lines = [f"Action:   {intent.action}"]
    params = dict(intent.params)
    # Money is USD cents everywhere in Quantersign, so show it as dollars.
    if isinstance(params.get("amount"), int) and params.get("currency") == "USD":
        lines.append(f"Amount:   {usd(params.pop('amount'))}")
        params.pop("currency")
    for key, value in params.items():
        lines.append(f"{key.capitalize() + ':':<10}{value}")
    lines.append(f"For:      {intent.audience}")
    remaining = int(intent.expires_at - now)
    lines.append(f"Expires:  in {remaining} s" if remaining > 0 else "Expires:  already expired")
    lines.append(f"Id:       {intent.id}")
    return "\n".join(lines)


def describe_mandate(mandate: Mandate) -> str:
    from .keys import PublicKey

    from .devices import fingerprint

    lines = ["STANDING PERMISSION (agents may act without asking you, within these limits)",
             f"For:      {mandate.audience}"]
    if mandate.delegate is None:
        lines.append("Who:      any agent connected to it")
    else:
        lines.append(f"Who:      only the agent with key {fingerprint(PublicKey.from_dict(mandate.delegate).key_id)}")
    for action, rule in mandate.actions.items():
        lines.append(f"May:      {action}")
        money = rule["params"].get("currency") == {"equals": "USD"}
        for name, constraint in rule["params"].items():
            lines.append(f"  {name + ':':<10}{_constraint_text(name, constraint, money)}")
        budget = rule.get("daily_budget")
        if budget:
            limit = usd(budget["max"]) if money and budget["param"] == "amount" else str(budget["max"])
            lines.append(f"  {'per day:':<10}at most {limit} in total")
    until = datetime.fromtimestamp(mandate.expires_at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    days = (mandate.expires_at - mandate.issued_at) // 86400
    lines.append(f"Until:    {until} ({days} days)")
    lines.append(f"Id:       {mandate.id}")
    return "\n".join(lines)


def _constraint_text(name: str, constraint: dict, money: bool) -> str:
    def value(v):
        return usd(v) if money and name == "amount" and isinstance(v, int) else str(v)

    if constraint.get("any"):
        return "anything"
    parts = []
    if "equals" in constraint:
        parts.append(f"exactly {constraint['equals']}")
    if "one_of" in constraint:
        parts.append("one of " + ", ".join(str(v) for v in constraint["one_of"]))
    if "min" in constraint:
        parts.append(f"at least {value(constraint['min'])}")
    if "max" in constraint:
        parts.append(f"at most {value(constraint['max'])}" + (" each" if money and name == "amount" else ""))
    return ", ".join(parts)
