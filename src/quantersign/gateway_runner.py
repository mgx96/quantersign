"""Start the gateway from a GatewayConfig, over stdio or over HTTP.

stdio: the agent starts the gateway as a program on the same machine
       (Claude Code, Claude Desktop, Gemini CLI, Cursor).
HTTP:  the agent connects to a URL (ChatGPT, Grok and other cloud agents,
       or any agent through its vendor's API). Every request must carry a
       secret token, so only agents you gave the token to can even talk to it.
"""

import contextlib
import hmac
import json
import os
from typing import AsyncIterator

import anyio
from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings

from .approvals import ApprovalQueue
from .audit import AuditLog
from .config import GatewayConfig
from .devices import DeviceRegistry
from .executor import Executor
from .gateway import Gateway
from .keys import PublicKey
from .mandate_store import MandateStore
from .nonces import SqliteNonceStore
from .trust import CombinedTrust, TrustStore

TOKEN_ENV = "QUANTERSIGN_GATEWAY_TOKEN"
TOKEN_FILE = "gateway.token"


def build_trust(config: GatewayConfig) -> TrustStore:
    trust = TrustStore()
    for key in config.trusted_keys:
        public_key = PublicKey.from_dict(json.loads(key.public_key_file.read_text()))
        actions = None if key.actions is None else set(key.actions)
        trust.add(public_key, name=key.name, actions=actions)
    return trust


@contextlib.asynccontextmanager
async def open_gateway(config: GatewayConfig) -> AsyncIterator[Gateway]:
    """Connect to the real tool server and build the gateway in front of it."""
    config.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    executor = Executor(
        audience=config.audience,
        # Trust keys listed in the config file, plus phones paired with `quantersign pair`.
        trust=CombinedTrust(build_trust(config), DeviceRegistry(str(config.state_dir / "devices.db"))),
        nonces=SqliteNonceStore(str(config.state_dir / "nonces.db")),
        mandates=MandateStore(str(config.state_dir / "mandates.db")),
        audit=AuditLog(str(config.state_dir / "audit.jsonl")),
        max_lifetime_seconds=max(900, config.intent_ttl_seconds),
    )
    approvals = ApprovalQueue(str(config.state_dir / "approvals.db"))
    upstream_params = StdioServerParameters(
        command=config.upstream.command,
        args=config.upstream.args,
        cwd=str(config.upstream.cwd) if config.upstream.cwd else None,
    )
    async with Client(upstream_params) as upstream:
        gateway = Gateway(
            upstream,
            config.upstream.name,
            executor,
            approvals,
            unsigned_ok=config.upstream.unsigned_ok,
            approval_timeout_seconds=config.approval_timeout_seconds,
            intent_ttl_seconds=config.intent_ttl_seconds,
        )
        await gateway.load_tools()
        yield gateway


# --- stdio ----------------------------------------------------------------


async def serve_stdio(config: GatewayConfig) -> None:
    async with open_gateway(config) as gateway:
        server = gateway.server()
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())


# --- HTTP -----------------------------------------------------------------


def load_token(config: GatewayConfig) -> str:
    """The secret every HTTP request must carry, from the environment or the token file."""
    token = os.environ.get(TOKEN_ENV)
    if not token:
        path = config.state_dir / TOKEN_FILE
        if path.exists():
            token = path.read_text().strip()
    if not token or len(token) < 32:
        raise SystemExit(
            f"HTTP mode needs a token of at least 32 characters. Run `quantersign token` "
            f"or set {TOKEN_ENV}."
        )
    return token


class BearerTokenGuard:
    """Refuses every HTTP request that does not carry `Authorization: Bearer <token>`.

    This decides who may talk to the gateway at all. It is separate from the
    signatures, which decide which actions may run. An agent with the token
    can propose actions, but still cannot run one without the user's signature.
    """

    def __init__(self, app, token: str):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            got = dict(scope["headers"]).get(b"authorization", b"")
            # compare_digest takes the same time whether the first or last
            # character is wrong, so the token cannot be guessed bit by bit.
            if not hmac.compare_digest(got, self.expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b"missing or wrong token\n"})
                return
        await self.app(scope, receive, send)


def build_http_app(gateway: Gateway, config: GatewayConfig, token: str):
    hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"] + [f"{h}:*" for h in config.http.allowed_hosts] + list(
        config.http.allowed_hosts
    )
    origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"] + [
        f"https://{h}" for h in config.http.allowed_hosts
    ]
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins
    )
    app = gateway.server().streamable_http_app(host=config.http.host, transport_security=security)
    return BearerTokenGuard(app, token)


async def serve_http(config: GatewayConfig) -> None:
    import uvicorn

    token = load_token(config)
    async with open_gateway(config) as gateway:
        app = build_http_app(gateway, config, token)
        server = uvicorn.Server(
            uvicorn.Config(app, host=config.http.host, port=config.http.port, log_level="warning")
        )
        print(
            f"Quantersign gateway listening on http://{config.http.host}:{config.http.port}/mcp",
            flush=True,
        )
        await server.serve()


def run(config: GatewayConfig, http: bool = False) -> None:
    anyio.run(serve_http if http else serve_stdio, config)
