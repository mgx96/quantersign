"""The iPhone app's Swift code and the Python code must agree byte for byte.

These tests build the Swift helper (approver-ios/QuantersignKit, target qs-tool)
and feed it bytes made by Python. Skipped on machines without Swift.
"""

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from quantersign import Intent
from quantersign.canonical import canonical_bytes
from quantersign.keys import PublicKey, key_id_for

KIT = Path(__file__).parent.parent / "approver-ios" / "QuantersignKit"

pytestmark = pytest.mark.skipif(shutil.which("swift") is None, reason="Swift is not installed")


@pytest.fixture(scope="module")
def qs_tool():
    subprocess.run(["swift", "build", "-c", "release", "--product", "qs-tool"], cwd=KIT, check=True,
                   capture_output=True)
    binary = subprocess.run(["swift", "build", "-c", "release", "--show-bin-path"], cwd=KIT, check=True,
                            capture_output=True, text=True).stdout.strip()
    return str(Path(binary) / "qs-tool")


TRICKY_VALUES = [
    "plain",
    'quote " and backslash \\',
    "newline\n tab\t return\r",
    "control \x01 \x1f and delete \x7f",
    "Malmö, Zürich, São Paulo",
    "emoji \U0001F600 and CJK 日本",
    "line separator   paragraph  ",
    "Сity Power with a Cyrillic С",
    "",
    "/slash/",
]


def test_swift_reproduces_python_bytes_exactly(qs_tool):
    vectors = []
    for i, text in enumerate(TRICKY_VALUES):
        params = {"to": text, "amount": i * 100, "Zebra": True, "apple": None, "ñ": [-1, 0, 2**62], "nested": {"b": text, "a": []}}
        intent = Intent.create("bank.transfer", params, audience="gw")
        vectors.append(base64.b64encode(canonical_bytes(intent.to_dict())).decode())
    result = subprocess.run([qs_tool, "roundtrip"], input="\n".join(vectors), capture_output=True, text=True, check=True)
    assert result.stdout.split("\n")[: len(vectors)] == ["ok"] * len(vectors), result.stdout


def test_swift_rejects_what_python_would_not_write(qs_tool):
    bad = [b'{"a": 1}', b'{"b":1,"a":2}', b'{"a":1.0}', b'{"a":"\\u0041"}']
    result = subprocess.run([qs_tool, "roundtrip"], input="\n".join(base64.b64encode(b).decode() for b in bad),
                            capture_output=True, text=True, check=True)
    assert all(line.startswith("err") for line in result.stdout.strip().split("\n"))


def test_cryptokit_signature_verifies_in_python(qs_tool):
    intent = Intent.create("bank.transfer", {"amount": 10000, "currency": "USD", "to": "City Power"}, audience="gw")
    request = {"id": intent.id, "intent": base64.b64encode(canonical_bytes(intent.to_dict())).decode()}
    out = json.loads(subprocess.run([qs_tool, "sign"], input=json.dumps(request), capture_output=True,
                                    text=True, check=True).stdout)

    public_key = PublicKey("ML-DSA-65", base64.b64decode(out["public_key"]))
    assert public_key.verify(intent.signing_bytes(), base64.b64decode(out["signature"]))
    assert out["key_id"] == key_id_for("ML-DSA-65", public_key.key_bytes)
    assert out["rows"] == ["Amount: $100.00 USD", "To: City Power"]
    assert out["warnings"] == []


def test_lookalike_letters_are_flagged(qs_tool):
    intent = Intent.create("bank.transfer", {"amount": 1, "currency": "USD", "to": "Сity Power"}, audience="gw")
    request = {"id": intent.id, "intent": base64.b64encode(canonical_bytes(intent.to_dict())).decode()}
    out = json.loads(subprocess.run([qs_tool, "sign"], input=json.dumps(request), capture_output=True,
                                    text=True, check=True).stdout)
    assert out["warnings"] and "To" in out["warnings"][0]


def test_wrong_request_id_is_refused(qs_tool):
    intent = Intent.create("bank.transfer", {"amount": 1, "currency": "USD", "to": "x"}, audience="gw")
    request = {"id": "0" * 16, "intent": base64.b64encode(canonical_bytes(intent.to_dict())).decode()}
    result = subprocess.run([qs_tool, "sign"], input=json.dumps(request), capture_output=True, text=True)
    assert result.returncode != 0


def test_swift_signature_goes_through_relay_to_gateway(qs_tool, tmp_path):
    import anyio
    import httpx2

    from quantersign import Executor
    from quantersign.approvals import ApprovalQueue
    from quantersign.devices import DeviceRegistry
    from quantersign.relay import build_relay
    from quantersign.trust import CombinedTrust, TrustStore

    queue = ApprovalQueue(str(tmp_path / "q.db"))
    registry = DeviceRegistry(str(tmp_path / "d.db"))
    intent = Intent.create("bank.transfer", {"amount": 10000, "currency": "USD", "to": "City Power"}, audience="gw")
    queue.submit(intent)

    raw = base64.b64encode(canonical_bytes(intent.to_dict())).decode()
    out = json.loads(subprocess.run([qs_tool, "sign"], input=json.dumps({"id": intent.id, "intent": raw}),
                                    capture_output=True, text=True, check=True).stdout)
    phone_key = PublicKey("ML-DSA-65", base64.b64decode(out["public_key"]))
    token = registry.claim(registry.new_pairing_code(), "iPhone", phone_key)
    registry.confirm(phone_key.key_id)

    async def send():
        transport = httpx2.ASGITransport(app=build_relay(queue, registry))
        async with httpx2.AsyncClient(transport=transport, base_url="http://relay") as client:
            return await client.post("/v1/approve", json={"id": intent.id, "signature": out["signature"]},
                                     headers={"Authorization": f"Bearer {token}"})

    assert anyio.run(send).status_code == 200
    executor = Executor("gw", CombinedTrust(TrustStore(), registry))
    executor.register("bank.transfer", lambda amount, currency, to: None)
    assert executor.verify(queue.get(intent.id).signed) == intent


def test_phone_shows_and_signs_a_mandate(qs_tool):
    from quantersign import SigningKey
    from quantersign.devices import fingerprint
    from quantersign.mandate import Mandate

    agent = SigningKey.generate()
    rules = {"bank.transfer": {
        "params": {"to": {"one_of": ["City Power", "Acme Rentals"]}, "currency": {"equals": "USD"},
                   "amount": {"min": 1, "max": 20000}},
        "daily_budget": {"param": "amount", "max": 50000}}}
    mandate = Mandate.create("demo-bank-gateway", rules, days=30, delegate=agent.as_delegate())
    request = {"id": mandate.id, "kind": "mandate",
               "mandate": base64.b64encode(canonical_bytes(mandate.to_dict())).decode()}
    out = json.loads(subprocess.run([qs_tool, "sign"], input=json.dumps(request), capture_output=True,
                                    text=True, check=True).stdout)

    public_key = PublicKey("ML-DSA-65", base64.b64decode(out["public_key"]))
    assert public_key.verify(mandate.signing_bytes(), base64.b64decode(out["signature"]))
    rows = "\n".join(out["rows"])
    assert "To: one of City Power, Acme Rentals" in rows
    assert "Amount: at least $0.01 USD, at most $200.00 USD each" in rows
    assert "Per day: at most $500.00 USD in total" in rows
    assert fingerprint(agent.key_id) in rows
    assert any("without asking you" in w for w in out["warnings"])


def test_phone_flags_loose_mandates(qs_tool):
    from quantersign.mandate import Mandate

    loose = Mandate.create("gw", {"bank.transfer": {"params": {"to": {"any": True}, "amount": {"any": True}}}}, days=60)
    request = {"id": loose.id, "kind": "mandate",
               "mandate": base64.b64encode(canonical_bytes(loose.to_dict())).decode()}
    out = json.loads(subprocess.run([qs_tool, "sign"], input=json.dumps(request), capture_output=True,
                                    text=True, check=True).stdout)
    warnings = " ".join(out["warnings"])
    assert "more than a month" in warnings and "may be anything" in warnings and "no daily budget" in warnings
