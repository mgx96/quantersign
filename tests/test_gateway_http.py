"""Run `quantersign gateway --http` as a real server and talk to it over HTTP."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from quantersign.approvals import ApprovalQueue
from quantersign.cli import main as cli
from quantersign.keys import SigningKey

BANK = Path(__file__).parent.parent / "examples" / "bank" / "bank_server.py"
TOKEN = "t" * 43


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("QUANTERSIGN_HOME", str(home))
    assert cli(["keygen"]) == 0
    port = free_port()
    config = tmp_path / "gateway.toml"
    config.write_text(
        f"""
audience = "http-gateway"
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

[http]
port = {port}
"""
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "quantersign.cli", "gateway", str(config), "--http"],
        env={**os.environ, "QUANTERSIGN_HOME": str(home), "QUANTERSIGN_GATEWAY_TOKEN": TOKEN},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    for _ in range(100):
        try:
            httpx2.get(url, timeout=0.2)
            break
        except httpx2.TransportError:
            time.sleep(0.05)
    yield url, home
    proc.terminate()
    proc.wait(timeout=5)


def test_requests_without_the_right_token_are_refused(gateway):
    url, _ = gateway
    hello = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert httpx2.post(url, json=hello).status_code == 401
    assert httpx2.post(url, json=hello, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert httpx2.post(url, json=hello, headers={"Authorization": TOKEN}).status_code == 401


def test_unknown_host_header_is_refused(gateway):
    url, _ = gateway
    headers = {"Authorization": f"Bearer {TOKEN}", "Host": "evil.example", "Content-Type": "application/json"}
    response = httpx2.post(url, content=b"{}", headers=headers)
    assert response.status_code in (400, 403, 421)


@pytest.mark.anyio
async def test_full_flow_over_http(gateway):
    url, home = gateway
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"})
    async with Client(streamable_http_client(url, http_client=http)) as agent:
        balance = await agent.call_tool("get_balance", {})
        assert "10,000.00" in balance.content[0].text

        first = await agent.call_tool("transfer", {"amount": 4200, "currency": "USD", "to": "City Power"})
        assert "Approval required" in first.content[0].text

        queue = ApprovalQueue(str(home / "approvals.db"))
        request = queue.pending()[0]
        queue.approve(SigningKey.load(home / "device.key").sign(request.intent))

        done = await agent.call_tool("transfer", {"_quantersign": request.intent.id})
        assert "Sent $42.00 USD to City Power" in done.content[0].text
