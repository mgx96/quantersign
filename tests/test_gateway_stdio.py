"""Run the real `quantersign gateway` process, the way an agent would."""

import os
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from quantersign.approvals import ApprovalQueue
from quantersign.cli import main as cli
from quantersign.keys import SigningKey

BANK = Path(__file__).parent.parent / "examples" / "bank" / "bank_server.py"
pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def test_gateway_process_end_to_end(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("QUANTERSIGN_HOME", str(home))
    assert cli(["keygen"]) == 0
    config = tmp_path / "gateway.toml"
    config.write_text(
        f"""
audience = "test-gateway"
approval_timeout_seconds = 0
state_dir = "{home}"

[[trusted_keys]]
name = "device"
public_key_file = "{home / 'device.pub.json'}"

[upstream]
name = "bank"
command = "python"
args = ["{BANK}"]
unsigned_ok = ["get_balance"]
"""
    )
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "quantersign.cli", "gateway", str(config)],
        env={**os.environ, "QUANTERSIGN_HOME": str(home)},
    )
    async with Client(params) as agent:
        assert "10,000.00" in (await agent.call_tool("get_balance", {})).content[0].text
        first = await agent.call_tool("transfer", {"amount": 2500, "currency": "USD", "to": "Acme Rentals"})
        assert "Approval required" in first.content[0].text

        queue = ApprovalQueue(str(home / "approvals.db"))
        request = queue.pending()[0]
        queue.approve(SigningKey.load(home / "device.key").sign(request.intent))

        done = await agent.call_tool("transfer", {"_quantersign": request.intent.id})
        assert "Sent $25.00 USD to Acme Rentals" in done.content[0].text
