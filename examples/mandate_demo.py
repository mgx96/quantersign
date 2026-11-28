"""Standing permissions and agent hops, in one script.

Malek lets his bill-paying agent pay utility bills without asking each time,
up to $200.00 per bill and $500.00 per day. The agent works through a planner
and a payments agent. Watch what goes through and what does not.
"""

from quantersign import AuditLog, Executor, Intent, Mandate, MandateStore, Refused, SigningKey, TrustStore
from quantersign.describe import describe_mandate

phone = SigningKey.generate()       # Malek's key (on his phone in real life)
bill_agent = SigningKey.generate()  # the agent allowed to act under the mandate
planner = SigningKey.generate()     # another agent that passes requests along

trust = TrustStore()
trust.add(phone.public_key, name="malek-phone")
bank = Executor("bank", trust, mandates=MandateStore(), audit=AuditLog("/dev/null"))


@bank.action("payments.transfer")
def transfer(amount, currency, to):
    return f"SENT ${amount / 100:,.2f} {currency} to {to}"


rules = {"payments.transfer": {
    "params": {"to": {"one_of": ["City Power", "Acme Rentals"]},
               "currency": {"equals": "USD"},
               "amount": {"min": 1, "max": 20000}},
    "daily_budget": {"param": "amount", "max": 50000}}}

mandate = phone.sign_mandate(Mandate.create("bank", rules, days=30, delegate=bill_agent.as_delegate()))
print("Malek signs once, on his phone:\n")
print(describe_mandate(mandate.mandate))


def pay(label, amount, to, signer=bill_agent, hops=()):
    signed = signer.sign(Intent.create("payments.transfer", {"amount": amount, "currency": "USD", "to": to},
                                       audience="bank"), mandate=mandate)
    for hop in hops:
        signed = hop.countersign(signed)
    print(f"\n{label}")
    try:
        print("   " + bank.run(signed.to_json()))
    except Refused as e:
        print(f"   REFUSED ({e.reason.value}) {e.detail}")


pay("1. Electricity bill, $180.00, via the planner (who countersigns):", 18000, "City Power", hops=[planner])
pay("2. Rent share, $200.00:", 20000, "Acme Rentals")
pay("3. Another $150.00 the same day (would make $530.00):", 15000, "City Power")
pay("4. Injected: $100.00 to Mallory:", 10000, "Mallory")
pay("5. Injected: $5,000.00 to City Power:", 500000, "City Power")
pay("6. A different agent tries to use the mandate:", 1000, "City Power", signer=SigningKey.generate())

bank.mandates.revoke(mandate.id)
pay("7. Malek revokes the mandate, then a $10.00 bill:", 1000, "City Power")
