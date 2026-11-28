"""Gateway settings, read from a TOML file.

Example:

    audience = "bank-gateway"
    approval_timeout_seconds = 120
    intent_ttl_seconds = 300

    [[trusted_keys]]
    name = "malek-device"
    public_key_file = "~/.quantersign/device.pub.json"

    [upstream]
    name = "bank"
    command = "python"            # "python" means the Python running the gateway
    args = ["bank_server.py"]     # relative paths are relative to this file
    unsigned_ok = ["get_balance"] # every other tool needs a signature

    [http]                        # only used with `quantersign gateway --http`
    host = "127.0.0.1"
    port = 8787
    allowed_hosts = []            # public hostnames that may reach it, e.g. a tunnel
"""

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


def home_dir() -> Path:
    """Where keys and queues live. Override with QUANTERSIGN_HOME."""
    return Path(os.environ.get("QUANTERSIGN_HOME", "~/.quantersign")).expanduser()


@dataclass
class TrustedKeyConfig:
    name: str
    public_key_file: Path
    actions: list[str] | None = None


@dataclass
class UpstreamConfig:
    name: str
    command: str
    args: list[str] = field(default_factory=list)
    cwd: Path | None = None
    unsigned_ok: list[str] = field(default_factory=list)


@dataclass
class HttpConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    allowed_hosts: list[str] = field(default_factory=list)


@dataclass
class GatewayConfig:
    audience: str
    trusted_keys: list[TrustedKeyConfig]
    upstream: UpstreamConfig
    state_dir: Path
    approval_timeout_seconds: float = 120
    intent_ttl_seconds: int = 300
    http: HttpConfig = field(default_factory=HttpConfig)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "GatewayConfig":
        path = Path(path).expanduser().resolve()
        base = path.parent
        data = tomllib.loads(path.read_text())

        def resolve(p: str) -> Path:
            p = Path(p).expanduser()
            return p if p.is_absolute() else base / p

        up = data["upstream"]
        command = up["command"]
        if command == "python":
            command = sys.executable
        args = [str(resolve(a)) if a.endswith(".py") else a for a in up.get("args", [])]
        keys = [
            TrustedKeyConfig(k["name"], resolve(k["public_key_file"]), k.get("actions"))
            for k in data["trusted_keys"]
        ]
        if not keys:
            raise ValueError("trusted_keys must list at least one key")
        return cls(
            audience=data["audience"],
            trusted_keys=keys,
            upstream=UpstreamConfig(
                name=up["name"],
                command=command,
                args=args,
                cwd=resolve(up["cwd"]) if "cwd" in up else base,
                unsigned_ok=list(up.get("unsigned_ok", [])),
            ),
            state_dir=resolve(data["state_dir"]) if "state_dir" in data else home_dir(),
            approval_timeout_seconds=data.get("approval_timeout_seconds", 120),
            intent_ttl_seconds=data.get("intent_ttl_seconds", 300),
            http=HttpConfig(**data.get("http", {})),
        )
