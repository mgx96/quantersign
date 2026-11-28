import json

import pytest

from quantersign import Executor, Intent, Reason, Refused, SigningKey, TrustStore
from quantersign.audit import AuditLog
from quantersign.mandate import Mandate, RuleViolation
from quantersign.mandate_store import MandateStore
from quantersign.signed import SignedIntent

NOW = 1_800_000_000  # a fixed moment, 2027-01-15 08:00 UTC

BILLS = {
    "payments.transfer": {
        "params": {
            "to": {"one_of": ["City Power", "Acme Rentals"]},
            "currency": {"equals": "USD"},
            "amount": {"min": 1, "max": 20000},          # $200.00 each
        },
        "daily_budget": {"param": "amount", "max": 50000},  # $500.00 per day
    }
}


@pytest.fixture(scope="module")
def user():
    return SigningKey.generate()


@pytest.fixture(scope="module")
def agent():
    return SigningKey.generate()


@pytest.fixture
def bank(user, tmp_path):
    trust = TrustStore()
    trust.add(user.public_key, name="malek")
    executor = Executor("bank", trust, mandates=MandateStore(str(tmp_path / "m.db")),
                        audit=AuditLog(str(tmp_path / "audit.jsonl")), clock=lambda: NOW)
    executor.register("payments.transfer", lambda amount, currency, to: None)
    executor.register("payments.close_account", lambda: None)
    return executor


def intent(amount=10000, to="City Power", action="payments.transfer", **extra):
    params = {"amount": amount, "currency": "USD", "to": to, **extra}
    return Intent.create(action, params, audience="bank", now=NOW)


def refused(fn, *args):
    with pytest.raises(Refused) as e:
        fn(*args)
    return e.value.reason


# --- rules ------------------------------------------------------------------

def test_rules_allow_and_deny():
    m = Mandate.create("bank", BILLS, now=NOW)
    assert m.check("payments.transfer", {"amount": 100, "currency": "USD", "to": "City Power"}) == ("amount", 100)
    for params, why in [
        ({"amount": 100, "currency": "USD", "to": "Mallory"}, "one of"),
        ({"amount": 20001, "currency": "USD", "to": "City Power"}, "above"),
        ({"amount": 0, "currency": "USD", "to": "City Power"}, "below"),
        ({"amount": 100, "currency": "EUR", "to": "City Power"}, "must be"),
        ({"amount": 100, "currency": "USD", "to": "City Power", "memo": "x"}, "says nothing about memo"),
        ({"amount": 100, "currency": "USD"}, "missing"),
    ]:
        with pytest.raises(RuleViolation, match=why):
            m.check("payments.transfer", params)
    with pytest.raises(RuleViolation, match="does not cover"):
        m.check("payments.close_account", {})


def test_true_is_not_one():
    m = Mandate.create("bank", {"a": {"params": {"x": {"equals": 1}}}}, now=NOW)
    with pytest.raises(RuleViolation):
        m.check("a", {"x": True})


@pytest.mark.parametrize("actions", [
    {},                                                               # nothing allowed
    {"a": {"params": {"x": {"like": "%"}}}},                          # unknown constraint
    {"a": {"params": {"x": {"max": 1.5}}}},                           # float limit
    {"a": {"params": {"x": {"any": True, "max": 3}}}},                # any mixed with others
    {"a": {"params": {"x": {"any": True}}, "daily_budget": {"param": "y", "max": 5}}},  # budget on unknown param
])
def test_malformed_rules_are_refused_before_signing(actions):
    with pytest.raises(ValueError):
        Mandate.create("bank", actions, now=NOW)


# --- the gateway path: a stored mandate with no named agent ---------------------

def test_mandate_covers_small_bills_until_budget_runs_out(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    bank.verify_under_mandate(intent(20000), signed)
    bank.verify_under_mandate(intent(20000, to="Acme Rentals"), signed)
    assert refused(bank.verify_under_mandate, intent(15000), signed) == Reason.BUDGET_EXCEEDED
    bank.verify_under_mandate(intent(10000), signed)  # exactly $500.00 in total is fine
    assert bank.mandates.spent(signed.id, "2027-01-15") == 50000


def test_budget_resets_the_next_day(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    for _ in range(2):
        bank.verify_under_mandate(intent(20000), signed)
    bank.clock = lambda: NOW + 86400
    bank.verify_under_mandate(Intent.create("payments.transfer", {"amount": 20000, "currency": "USD",
                                            "to": "City Power"}, audience="bank", now=NOW + 86400), signed)


def test_outside_the_rules_is_refused(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    assert refused(bank.verify_under_mandate, intent(to="Mallory"), signed) == Reason.OUTSIDE_MANDATE
    assert refused(bank.verify_under_mandate, intent(25000), signed) == Reason.OUTSIDE_MANDATE


def test_mandate_signed_by_someone_else_is_refused(bank):
    forged = SigningKey.generate().sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    assert refused(bank.verify_under_mandate, intent(), forged) == Reason.UNKNOWN_KEY


def test_edited_mandate_is_refused(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    data = json.loads(signed.to_json())
    data["mandate"]["actions"]["payments.transfer"]["params"]["to"]["one_of"].append("Mallory")
    from quantersign.signed import SignedMandate
    edited = SignedMandate.from_json(json.dumps(data))
    assert refused(bank.verify_under_mandate, intent(to="Mallory"), edited) == Reason.BAD_MANDATE


def test_intent_signature_cannot_pass_as_mandate_signature(bank, user):
    """Different domain labels: a signature on one kind never verifies as the other."""
    m = Mandate.create("bank", BILLS, now=NOW)
    from quantersign.signed import SignedMandate
    wrong = SignedMandate(m, user.algorithm, user.key_id, user.sign_bytes(m.signing_bytes()[len(b"quantersign/1 mandate\x00"):]))
    assert refused(bank.verify_under_mandate, intent(), wrong) == Reason.BAD_MANDATE


def test_revoked_and_expired_and_too_long(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    bank.mandates.revoke(signed.id)
    assert refused(bank.verify_under_mandate, intent(), signed) == Reason.MANDATE_REVOKED

    old = user.sign_mandate(Mandate.create("bank", BILLS, days=1, now=NOW - 2 * 86400))
    assert refused(bank.verify_under_mandate, intent(), old) == Reason.MANDATE_EXPIRED

    forever = user.sign_mandate(Mandate.create("bank", BILLS, days=3650, now=NOW))
    assert refused(bank.verify_under_mandate, intent(), forever) == Reason.MANDATE_TOO_LONG


def test_mandate_for_another_executor_is_refused(bank, user):
    signed = user.sign_mandate(Mandate.create("email", BILLS, now=NOW))
    assert refused(bank.verify_under_mandate, intent(), signed) == Reason.WRONG_AUDIENCE


def test_replay_under_mandate_does_not_spend_twice(bank, user):
    signed = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    one = intent(20000)
    bank.verify_under_mandate(one, signed)
    assert refused(bank.verify_under_mandate, one, signed) == Reason.REPLAYED
    assert bank.mandates.spent(signed.id, "2027-01-15") == 20000


# --- the agent path: a named agent signs, carrying the mandate ------------------------

def test_named_agent_signs_under_mandate(bank, user, agent):
    mandate = user.sign_mandate(Mandate.create("bank", BILLS, delegate=agent.as_delegate(), now=NOW))
    assert bank.verify(agent.sign(intent(), mandate=mandate)).params["to"] == "City Power"


def test_other_agent_cannot_use_the_mandate(bank, user, agent):
    mandate = user.sign_mandate(Mandate.create("bank", BILLS, delegate=agent.as_delegate(), now=NOW))
    thief = SigningKey.generate()
    assert refused(bank.verify, thief.sign(intent(), mandate=mandate)) == Reason.DELEGATE_MISMATCH


def test_agent_needs_a_mandate_that_names_it(bank, user, agent):
    open_mandate = user.sign_mandate(Mandate.create("bank", BILLS, now=NOW))
    assert refused(bank.verify, agent.sign(intent(), mandate=open_mandate)) == Reason.DELEGATE_MISMATCH


def test_named_agent_still_bound_by_rules(bank, user, agent):
    mandate = user.sign_mandate(Mandate.create("bank", BILLS, delegate=agent.as_delegate(), now=NOW))
    assert refused(bank.verify, agent.sign(intent(to="Mallory"), mandate=mandate)) == Reason.OUTSIDE_MANDATE


def test_agent_signed_intent_survives_json(bank, user, agent):
    mandate = user.sign_mandate(Mandate.create("bank", BILLS, delegate=agent.as_delegate(), now=NOW))
    wire = agent.sign(intent(), mandate=mandate).to_json()
    assert bank.verify(wire).action == "payments.transfer"


# --- countersignatures ----------------------------------------------------------------

def test_hops_countersign_and_are_checked(bank, user):
    planner, booker = SigningKey.generate(), SigningKey.generate()
    signed = user.sign(intent())
    signed = booker.countersign(planner.countersign(signed))
    wire = SignedIntent.from_json(signed.to_json())
    assert len(wire.countersignatures) == 2
    bank.verify(wire)
    entry = bank.audit.read()[-1]
    assert entry["decision"] == "accepted"
    assert entry["hops"] == [planner.key_id, booker.key_id]


def test_tampered_or_reordered_hops_are_refused(bank, user):
    planner, booker = SigningKey.generate(), SigningKey.generate()
    signed = booker.countersign(planner.countersign(user.sign(intent())))
    swapped = SignedIntent(signed.intent, signed.algorithm, signed.key_id, signed.signature, None,
                           tuple(reversed(signed.countersignatures)))
    assert refused(bank.verify, swapped) == Reason.BAD_COUNTERSIGNATURE
    dropped_first = SignedIntent(signed.intent, signed.algorithm, signed.key_id, signed.signature, None,
                                 signed.countersignatures[1:])
    assert refused(bank.verify, dropped_first) == Reason.BAD_COUNTERSIGNATURE


def test_refusals_are_audited_too(bank):
    with pytest.raises(Refused):
        bank.verify(SigningKey.generate().sign(intent()))
    entry = bank.audit.read()[-1]
    assert entry["decision"] == "refused" and entry["reason"] == "unknown_key"
