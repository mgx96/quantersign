import base64
import json

import anyio
import httpx2
import pytest

from quantersign import Executor, Intent, SigningKey
from quantersign.approvals import APPROVED, REJECTED, ApprovalQueue
from quantersign.devices import DeviceRegistry, PairingError
from quantersign.intent import DOMAIN
from quantersign.relay import build_relay
from quantersign.trust import CombinedTrust, TrustStore


@pytest.fixture(scope="module")
def phone_key():
    return SigningKey.generate("ML-DSA-65")  # what the iPhone's Secure Enclave uses


@pytest.fixture
def env(tmp_path):
    queue = ApprovalQueue(str(tmp_path / "q.db"))
    registry = DeviceRegistry(str(tmp_path / "d.db"))
    return queue, registry, build_relay(queue, registry)


def call(app, method, path, token=None, body=None):
    async def go():
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="http://relay") as client:
            return await client.request(method, path, json=body, headers=headers)

    return anyio.run(go)


def pair(app, registry, key, confirm=True):
    code = registry.new_pairing_code()
    response = call(app, "POST", "/v1/pair", body={
        "code": code, "name": "Malek's iPhone", "algorithm": key.algorithm,
        "public_key": base64.b64encode(key.public_key.key_bytes).decode(),
    })
    assert response.status_code == 200, response.text
    if confirm:
        registry.confirm(key.key_id)
    return code, response.json()["token"]


def submit(queue, **params):
    intent = Intent.create("bank.transfer", params or {"amount": 10000, "currency": "USD", "to": "City Power"},
                           audience="gw")
    queue.submit(intent)
    return intent


def test_pairing_code_works_once(env, phone_key):
    queue, registry, app = env
    code, token = pair(app, registry, phone_key)
    with pytest.raises(PairingError):
        registry.claim(code, "again", SigningKey.generate("ML-DSA-65").public_key)


def test_unknown_pairing_code_is_refused(env, phone_key):
    queue, registry, app = env
    response = call(app, "POST", "/v1/pair", body={
        "code": "guess", "algorithm": "ML-DSA-65",
        "public_key": base64.b64encode(phone_key.public_key.key_bytes).decode()})
    assert response.status_code == 400


def test_unconfirmed_phone_sees_nothing(env, phone_key):
    queue, registry, app = env
    submit(queue)
    _, token = pair(app, registry, phone_key, confirm=False)
    assert call(app, "GET", "/v1/device", token).json()["status"] == "unconfirmed"
    assert call(app, "GET", "/v1/pending", token).status_code == 401
    assert registry.get(phone_key.key_id) is None  # and the gateway does not trust it


def test_no_token_sees_nothing(env):
    queue, registry, app = env
    assert call(app, "GET", "/v1/pending").status_code == 401
    assert call(app, "GET", "/v1/pending", "made-up").status_code == 401


def test_phone_approves_exact_bytes(env, phone_key):
    queue, registry, app = env
    intent = submit(queue)
    _, token = pair(app, registry, phone_key)

    pending = call(app, "GET", "/v1/pending", token).json()["requests"]
    assert len(pending) == 1
    raw = base64.b64decode(pending[0]["intent"])
    assert json.loads(raw) == intent.to_dict()

    # The phone signs DOMAIN + the bytes it was shown.
    from quantersign._oqs import oqs
    with oqs.Signature("ML-DSA-65", secret_key=phone_key._secret_key) as s:
        signature = s.sign(DOMAIN + raw)
    response = call(app, "POST", "/v1/approve", token, {"id": pending[0]["id"],
                     "signature": base64.b64encode(signature).decode()})
    assert response.status_code == 200, response.text
    request = queue.get(intent.id)
    assert request.status == APPROVED

    # The gateway trusts the paired phone and accepts the approval.
    executor = Executor("gw", CombinedTrust(TrustStore(), registry))
    executor.register("bank.transfer", lambda amount, currency, to: None)
    assert executor.verify(request.signed) == intent


def test_wrong_signature_is_not_stored(env, phone_key):
    queue, registry, app = env
    intent = submit(queue)
    _, token = pair(app, registry, phone_key)
    other = Intent.create("bank.transfer", {"amount": 1, "currency": "USD", "to": "Mallory"}, audience="gw")
    bad = phone_key.sign(other).signature
    response = call(app, "POST", "/v1/approve", token, {"id": intent.id, "signature": base64.b64encode(bad).decode()})
    assert response.status_code == 400
    assert queue.get(intent.id).status == "pending"


def test_phone_can_reject(env, phone_key):
    queue, registry, app = env
    intent = submit(queue)
    _, token = pair(app, registry, phone_key)
    assert call(app, "POST", "/v1/reject", token, {"id": intent.id}).status_code == 200
    assert queue.get(intent.id).status == REJECTED


def test_unpaired_phone_loses_access(env, phone_key):
    queue, registry, app = env
    _, token = pair(app, registry, phone_key)
    registry.remove(phone_key.key_id)
    assert call(app, "GET", "/v1/pending", token).status_code == 401
    assert registry.get(phone_key.key_id) is None


def test_only_phone_algorithms_can_pair(env):
    queue, registry, app = env
    laptop_key = SigningKey.generate("ML-DSA-44")
    code = registry.new_pairing_code()
    response = call(app, "POST", "/v1/pair", body={
        "code": code, "algorithm": "ML-DSA-44",
        "public_key": base64.b64encode(laptop_key.public_key.key_bytes).decode()})
    assert response.status_code == 400


def test_phone_approves_a_mandate(tmp_path, phone_key):
    from quantersign.mandate import MANDATE_DOMAIN, Mandate
    from quantersign.mandate_store import MandateStore

    queue = ApprovalQueue(str(tmp_path / "q.db"))
    registry = DeviceRegistry(str(tmp_path / "d.db"))
    mandates = MandateStore(str(tmp_path / "m.db"))
    app = build_relay(queue, registry, mandates)
    mandate = Mandate.create("gw", {"bank.transfer": {"params": {"to": {"equals": "City Power"},
                                     "currency": {"equals": "USD"}, "amount": {"max": 20000}}}})
    queue.submit(mandate)
    _, token = pair(app, registry, phone_key)

    item = call(app, "GET", "/v1/pending", token).json()["requests"][0]
    assert item["kind"] == "mandate"
    raw = base64.b64decode(item["mandate"])

    from quantersign._oqs import oqs
    with oqs.Signature("ML-DSA-65", secret_key=phone_key._secret_key) as s:
        wrong_domain = s.sign(DOMAIN + raw)       # an intent-style signature must not work
        right = s.sign(MANDATE_DOMAIN + raw)
    bad = call(app, "POST", "/v1/approve", token, {"id": item["id"], "signature": base64.b64encode(wrong_domain).decode()})
    assert bad.status_code == 400
    good = call(app, "POST", "/v1/approve", token, {"id": item["id"], "signature": base64.b64encode(right).decode()})
    assert good.status_code == 200
    assert [m.id for m in mandates.active("gw")] == [mandate.id]
