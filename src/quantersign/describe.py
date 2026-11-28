"""Show an intent the way a person should read it before signing."""

import time

from .intent import Intent


def describe(intent: Intent, now: float | None = None) -> str:
    now = time.time() if now is None else now
    lines = [f"Action:   {intent.action}"]
    params = dict(intent.params)
    # Money is USD cents everywhere in Quantersign, so show it as dollars.
    if isinstance(params.get("amount"), int) and params.get("currency") == "USD":
        lines.append(f"Amount:   ${params.pop('amount') / 100:,.2f} USD")
        params.pop("currency")
    for key, value in params.items():
        lines.append(f"{key.capitalize() + ':':<10}{value}")
    lines.append(f"For:      {intent.audience}")
    remaining = int(intent.expires_at - now)
    lines.append(f"Expires:  in {remaining} s" if remaining > 0 else "Expires:  already expired")
    lines.append(f"Id:       {intent.id}")
    return "\n".join(lines)
