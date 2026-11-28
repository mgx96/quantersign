import json
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client

from quantersign import Executor, SigningKey, SqliteNonceStore, TrustStore
from quantersign.approvals import ApprovalQueue
from quantersign.gateway import SIGNATURE_ARG, Gateway

sys.path.insert(0, str(Path(__file__).parent.parent / "examples" / "bank"))
import bank_server  # noqa: E402

pytestmark = pytest.mark.anyio

ARGS = {"amount": 10000, "currency": "USD", "to": "City Power"}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
def device_key():
    return SigningKey.generate()


@pytest.fixture
def setup(tmp_path, device_key):
    bank_server.balance_cents = 1_000_000
    trust = TrustStore()
    trust.add(device_key.public_key, name="device")
    executor = Executor("bank-gateway", trust, nonces=SqliteNonceStore(str(tmp_path / "n.db")))
    queue = ApprovalQueue(str(tmp_path / "q.db"))
    return executor, queue


async def connect(setup, timeout=0.0):
    executor, queue = setup
    upstream = Client(bank_server.bank)
    await upstream.__aenter__()
    gateway = Gateway(
        upstream, "bank", executor, queue,
        unsigned_ok=["get_balance"], approval_timeout_seconds=timeout, poll_seconds=0.01,
    )
    await gateway.load_tools()
    agent = Client(gateway.server())
    await agent.__aenter__()
    return agent, upstream


async def close(agent, upstream):
    await agent.__aexit__(None, None, None)
    await upstream.__aexit__(None, None, None)


def text(result):
    return result.content[0].text


def approve_all(queue, key):
    for request in queue.pending():
        queue.approve(key.sign(request.intent))


async def test_tools_are_listed_with_signature_argument(setup):
    agent, up = await connect(setup)
    tools = {t.name: t for t in (await agent.list_tools()).tools}
    assert SIGNATURE_ARG in tools["transfer"].input_schema["properties"]
    assert SIGNATURE_ARG not in tools["get_balance"].input_schema["properties"]
    await close(agent, up)


async def test_unguarded_tool_passes_through(setup):
    agent, up = await connect(setup)
    assert "10,000.00" in text(await agent.call_tool("get_balance", {}))
    await close(agent, up)


async def test_unsigned_call_waits_for_approval_and_does_nothing(setup):
    agent, up = await connect(setup)
    result = await agent.call_tool("transfer", ARGS)
    assert result.is_error and "Approval required" in text(result)
    assert bank_server.balance_cents == 1_000_000
    await close(agent, up)


async def test_approve_then_retry_with_id(setup, device_key):
    executor, queue = setup
    agent, up = await connect(setup)
    await agent.call_tool("transfer", ARGS)
    request_id = queue.pending()[0].intent.id
    approve_all(queue, device_key)
    result = await agent.call_tool("transfer", {SIGNATURE_ARG: request_id})
    assert not result.is_error and "Sent $100.00 USD to City Power" in text(result)
    # The same approval cannot be used twice.
    again = await agent.call_tool("transfer", {SIGNATURE_ARG: request_id})
    assert again.is_error and "replayed" in text(again)
    assert bank_server.balance_cents == 990_000
    await close(agent, up)


async def test_approval_while_waiting_runs_in_one_call(setup, device_key):
    executor, queue = setup
    agent, up = await connect(setup, timeout=5)

    async def user_approves_soon():
        while not queue.pending():
            await anyio.sleep(0.01)
        approve_all(queue, device_key)

    async with anyio.create_task_group() as tg:
        tg.start_soon(user_approves_soon)
        result = await agent.call_tool("transfer", ARGS)
    assert not result.is_error and "Sent $100.00" in text(result)
    await close(agent, up)


async def test_rejected_is_refused(setup):
    executor, queue = setup
    agent, up = await connect(setup)
    await agent.call_tool("transfer", ARGS)
    request_id = queue.pending()[0].intent.id
    queue.reject(request_id)
    result = await agent.call_tool("transfer", {SIGNATURE_ARG: request_id})
    assert result.is_error and "rejected" in text(result)
    await close(agent, up)


async def test_changed_arguments_on_retry_are_refused(setup, device_key):
    executor, queue = setup
    agent, up = await connect(setup)
    await agent.call_tool("transfer", ARGS)
    request_id = queue.pending()[0].intent.id
    approve_all(queue, device_key)
    evil = dict(ARGS, amount=500_000, to="Mallory", **{SIGNATURE_ARG: request_id})
    result = await agent.call_tool("transfer", evil)
    assert result.is_error and "differ from what the user signed" in text(result)
    assert bank_server.balance_cents == 1_000_000
    await close(agent, up)


async def test_tampered_signed_intent_is_refused(setup, device_key):
    executor, queue = setup
    agent, up = await connect(setup)
    await agent.call_tool("transfer", ARGS)
    request = queue.pending()[0]
    data = json.loads(device_key.sign(request.intent).to_json())
    data["intent"]["params"]["to"] = "Mallory"
    result = await agent.call_tool("transfer", {SIGNATURE_ARG: json.dumps(data)})
    assert result.is_error and "bad_signature" in text(result)
    await close(agent, up)


async def test_attacker_key_is_refused(setup):
    executor, queue = setup
    agent, up = await connect(setup)
    await agent.call_tool("transfer", ARGS)
    forged = SigningKey.generate().sign(queue.pending()[0].intent)
    result = await agent.call_tool("transfer", {SIGNATURE_ARG: forged.to_json()})
    assert result.is_error and "unknown_key" in text(result)
    await close(agent, up)


async def test_bad_params_never_reach_the_user(setup):
    executor, queue = setup
    agent, up = await connect(setup)
    for args in (
        {"amount": 100.5, "currency": "USD", "to": "x"},             # float
        {"amount": "lots", "currency": "USD", "to": "x"},            # wrong type
        {"amount": 1, "currency": "USD", "to": "x", "memo": "hi"},   # unknown field
        {"amount": 1, "currency": "USD"},                            # missing field
    ):
        result = await agent.call_tool("transfer", args)
        assert result.is_error and "bad_params" in text(result), text(result)
    assert queue.pending() == []
    await close(agent, up)


async def test_mandate_lets_small_bills_through_without_asking(setup, device_key):
    from quantersign.mandate import Mandate

    executor, queue = setup
    rules = {"bank.transfer": {
        "params": {"to": {"one_of": ["City Power"]}, "currency": {"equals": "USD"}, "amount": {"max": 20000}},
        "daily_budget": {"param": "amount", "max": 30000}}}
    executor.mandates.add(device_key.sign_mandate(Mandate.create("bank-gateway", rules)))
    agent, up = await connect(setup)

    first = await agent.call_tool("transfer", {"amount": 20000, "currency": "USD", "to": "City Power"})
    assert not first.is_error and "standing permission" in first.content[-1].text

    # Over the daily budget: falls back to asking the user.
    second = await agent.call_tool("transfer", {"amount": 20000, "currency": "USD", "to": "City Power"})
    assert second.is_error and "Approval required" in text(second)

    # Outside the rules (other payee): asks the user too.
    third = await agent.call_tool("transfer", {"amount": 100, "currency": "USD", "to": "Mallory"})
    assert third.is_error and "Approval required" in text(third)

    assert bank_server.balance_cents == 1_000_000 - 20000
    await close(agent, up)


async def test_forged_mandate_in_store_is_ignored(setup):
    from quantersign.mandate import Mandate

    executor, queue = setup
    rules = {"bank.transfer": {"params": {"to": {"any": True}, "currency": {"any": True}, "amount": {"any": True}}}}
    executor.mandates.add(SigningKey.generate().sign_mandate(Mandate.create("bank-gateway", rules)))
    agent, up = await connect(setup)
    result = await agent.call_tool("transfer", {"amount": 900000, "currency": "USD", "to": "Mallory"})
    assert result.is_error and "Approval required" in text(result)
    assert bank_server.balance_cents == 1_000_000
    await close(agent, up)
