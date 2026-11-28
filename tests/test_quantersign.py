import json

import pytest

from quantersign import (
    Executor,
    Intent,
    Reason,
    Refused,
    SignedIntent,
    SigningKey,
    SqliteNonceStore,
    TrustStore,
)
from quantersign.canonical import canonical_bytes

NOW = 1_800_000_000


@pytest.fixture(scope="module")
def user_key():
    return SigningKey.generate()


@pytest.fixture
def bank(user_key):
    trust = TrustStore()
    trust.add(user_key.public_key, name="malek-phone")
    executor = Executor("bank", trust, clock=lambda: NOW)
    sent = []

    @executor.action("payments.transfer")
    def transfer(amount, currency, to):
        sent.append((amount, currency, to))
        return f"sent {amount} {currency} to {to}"

    executor.sent = sent
    return executor


def transfer_intent(**overrides):
    fields = dict(
        action="payments.transfer",
        params={"amount": 10000, "currency": "USD", "to": "Malmo"},
        audience="bank",
        now=NOW,
    )
    fields.update(overrides)
    return Intent.create(**fields)


def refused(executor, signed):
    with pytest.raises(Refused) as e:
        executor.run(signed)
    return e.value.reason


def test_signed_intent_runs_with_exact_params(bank, user_key):
    assert bank.run(user_key.sign(transfer_intent())) == "sent 10000 USD to Malmo"
    assert bank.sent == [(10000, "USD", "Malmo")]


def test_survives_json_round_trip_across_hops(bank, user_key):
    wire = user_key.sign(transfer_intent()).to_json()
    for _ in range(3):  # three agents pass it along untouched
        wire = SignedIntent.from_json(wire).to_json()
    assert bank.run(wire) == "sent 10000 USD to Malmo"


def test_tampered_amount_is_refused(bank, user_key):
    data = json.loads(user_key.sign(transfer_intent()).to_json())
    data["intent"]["params"]["amount"] = 1_000_000
    assert refused(bank, json.dumps(data)) == Reason.BAD_SIGNATURE
    assert bank.sent == []


def test_attacker_key_is_refused(bank):
    attacker = SigningKey.generate()
    assert refused(bank, attacker.sign(transfer_intent())) == Reason.UNKNOWN_KEY


def test_algorithm_swap_is_refused(bank, user_key):
    signed = user_key.sign(transfer_intent())
    swapped = SignedIntent(signed.intent, "Falcon-512", signed.key_id, signed.signature)
    assert refused(bank, swapped) == Reason.ALGORITHM_MISMATCH


def test_replay_is_refused(bank, user_key):
    signed = user_key.sign(transfer_intent())
    bank.run(signed)
    assert refused(bank, signed) == Reason.REPLAYED
    assert len(bank.sent) == 1


def test_wrong_executor_is_refused(bank, user_key):
    assert refused(bank, user_key.sign(transfer_intent(audience="email"))) == Reason.WRONG_AUDIENCE


def test_expired_is_refused(bank, user_key):
    old = transfer_intent(now=NOW - 600, ttl_seconds=300)
    assert refused(bank, user_key.sign(old)) == Reason.EXPIRED


def test_future_is_refused(bank, user_key):
    future = transfer_intent(now=NOW + 3600)
    assert refused(bank, user_key.sign(future)) == Reason.NOT_YET_VALID


def test_long_lived_is_refused(bank, user_key):
    forever = transfer_intent(ttl_seconds=10 * 365 * 24 * 3600)
    assert refused(bank, user_key.sign(forever)) == Reason.LIFETIME_TOO_LONG


def test_unknown_action_is_refused(bank, user_key):
    other = transfer_intent(action="payments.withdraw_all")
    assert refused(bank, user_key.sign(other)) == Reason.UNKNOWN_ACTION


def test_extra_params_are_refused(bank, user_key):
    extra = transfer_intent(params={"amount": 1, "currency": "USD", "to": "x", "memo": "y"})
    assert refused(bank, user_key.sign(extra)) == Reason.BAD_PARAMS


def test_key_scope_is_enforced(user_key):
    trust = TrustStore()
    trust.add(user_key.public_key, name="read-only", actions={"payments.balance"})
    executor = Executor("bank", trust, clock=lambda: NOW)
    executor.action("payments.transfer")(lambda amount, currency, to: None)
    assert refused(executor, user_key.sign(transfer_intent())) == Reason.ACTION_NOT_ALLOWED


def test_garbage_is_malformed(bank):
    assert refused(bank, "not json") == Reason.MALFORMED
    assert refused(bank, '{"intent": {}}') == Reason.MALFORMED


def test_unsigned_object_is_refused(bank):
    assert refused(bank, transfer_intent()) == Reason.MALFORMED


def test_floats_are_rejected():
    with pytest.raises(TypeError):
        transfer_intent(params={"amount": 100.0, "currency": "USD", "to": "x"})


def test_canonical_bytes_ignore_key_order():
    assert canonical_bytes({"b": 1, "a": 2}) == canonical_bytes({"a": 2, "b": 1}) == b'{"a":2,"b":1}'


def test_failed_check_does_not_burn_nonce(bank, user_key):
    intent = transfer_intent()
    bank.audience = "somewhere-else"
    assert refused(bank, user_key.sign(intent)) == Reason.WRONG_AUDIENCE
    bank.audience = "bank"
    assert bank.run(user_key.sign(intent)) == "sent 10000 USD to Malmo"


def test_sqlite_nonce_store_survives_restart(tmp_path):
    db = str(tmp_path / "nonces.db")
    assert SqliteNonceStore(db).claim("n1", NOW + 60, NOW) is True
    assert SqliteNonceStore(db).claim("n1", NOW + 60, NOW) is False


def test_key_save_and_load(tmp_path, user_key):
    path = tmp_path / "key.json"
    user_key.save(path)
    assert (path.stat().st_mode & 0o777) == 0o600
    loaded = SigningKey.load(path)
    assert loaded.key_id == user_key.key_id


@pytest.mark.parametrize("algorithm", ["ML-DSA-44", "ML-DSA-65", "Falcon-512"])
def test_each_lattice_algorithm_works(algorithm):
    key = SigningKey.generate(algorithm)
    trust = TrustStore()
    trust.add(key.public_key, name="k")
    executor = Executor("bank", trust, clock=lambda: NOW)
    executor.action("payments.transfer")(lambda amount, currency, to: "ok")
    assert executor.run(key.sign(transfer_intent())) == "ok"
