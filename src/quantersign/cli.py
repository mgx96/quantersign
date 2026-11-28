"""The `quantersign` command.

    quantersign keygen              make the device signing key
    quantersign pending             list actions waiting for approval
    quantersign approve [ID]        review and sign them
    quantersign reject ID           refuse one
    quantersign gateway CONFIG      run the MCP gateway for local agents (stdio)
    quantersign gateway CONFIG --http   run it as a URL for cloud agents
    quantersign token               make the secret token HTTP agents must send
"""

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path

from .algorithms import DEFAULT_ALGORITHM, SUPPORTED_ALGORITHMS
from .approvals import ApprovalQueue
from .config import GatewayConfig, home_dir
from .describe import describe
from .keys import SigningKey

KEY_FILE = "device.key"
PUBLIC_KEY_FILE = "device.pub.json"
QUEUE_FILE = "approvals.db"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="quantersign", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="make the device signing key")
    p.add_argument("--algorithm", default=DEFAULT_ALGORITHM, choices=sorted(SUPPORTED_ALGORITHMS))
    p.add_argument("--force", action="store_true", help="replace an existing key")

    sub.add_parser("pending", help="list actions waiting for approval")

    p = sub.add_parser("approve", help="review and sign pending actions")
    p.add_argument("id", nargs="?", help="only this request")

    p = sub.add_parser("reject", help="refuse a pending action")
    p.add_argument("id")

    p = sub.add_parser("gateway", help="run the MCP gateway")
    p.add_argument("config", help="path to the gateway TOML file")
    p.add_argument("--http", action="store_true", help="serve over HTTP instead of stdio")
    p.add_argument("--host", help="HTTP address to listen on (default from config, 127.0.0.1)")
    p.add_argument("--port", type=int, help="HTTP port (default from config, 8787)")

    p = sub.add_parser("token", help="make the secret token for HTTP mode")
    p.add_argument("--force", action="store_true", help="replace an existing token")

    args = parser.parse_args(argv)
    home = home_dir()
    home.mkdir(parents=True, exist_ok=True, mode=0o700)

    if args.command == "keygen":
        return keygen(home, args.algorithm, args.force)
    if args.command == "pending":
        return pending(home)
    if args.command == "approve":
        return approve(home, args.id)
    if args.command == "reject":
        ApprovalQueue(str(home / QUEUE_FILE)).reject(args.id)
        print(f"Rejected {args.id}")
        return 0
    if args.command == "token":
        return make_token(home, args.force)
    if args.command == "gateway":
        from .gateway_runner import run

        config = GatewayConfig.load(args.config)
        if args.host:
            config.http.host = args.host
        if args.port:
            config.http.port = args.port
        run(config, http=args.http)
        return 0
    return 1


def keygen(home: Path, algorithm: str, force: bool) -> int:
    key_path = home / KEY_FILE
    if key_path.exists() and not force:
        print(f"{key_path} already exists. Use --force to replace it.", file=sys.stderr)
        return 1
    key = SigningKey.generate(algorithm)
    key.save(key_path)
    (home / PUBLIC_KEY_FILE).write_text(json.dumps(key.public_key.to_dict(), indent=2))
    print(f"Signing key ({algorithm}) saved to {key_path}")
    print(f"Public key saved to {home / PUBLIC_KEY_FILE}")
    print(f"Key id: {key.key_id}")
    return 0


def make_token(home: Path, force: bool) -> int:
    from .gateway_runner import TOKEN_FILE

    path = home / TOKEN_FILE
    if path.exists() and not force:
        print(f"{path} already exists. Use --force to replace it.", file=sys.stderr)
        return 1
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
    print(f"Token saved to {path}")
    print("Give it to your agent as the header:  Authorization: Bearer <token>")
    print(token)
    return 0


def pending(home: Path) -> int:
    requests = ApprovalQueue(str(home / QUEUE_FILE)).pending()
    if not requests:
        print("Nothing waiting for approval.")
    for request in requests:
        print(describe(request.intent))
        print()
    return 0


def approve(home: Path, only_id: str | None) -> int:
    queue = ApprovalQueue(str(home / QUEUE_FILE))
    requests = queue.pending()
    if only_id:
        requests = [r for r in requests if r.intent.id == only_id]
    if not requests:
        print("Nothing waiting for approval.")
        return 0

    tty = _open_tty()
    if tty is None:
        # The approval must come from a person at a keyboard, not from a
        # program (such as the agent itself) running this command.
        print("quantersign approve needs a terminal. Run it yourself in a terminal window.", file=sys.stderr)
        return 1

    key = SigningKey.load(home / KEY_FILE)
    with tty:
        for request in requests:
            intent = request.intent
            print("\n" + describe(intent))
            if intent.expires_at <= time.time():
                queue.reject(intent.id)
                print("Expired, rejected.")
                continue
            print("Approve and sign? [y/N] ", end="", flush=True)
            answer = tty.readline().strip().lower()
            if answer == "y":
                queue.approve(key.sign(intent))
                print("Signed.")
            else:
                queue.reject(intent.id)
                print("Rejected.")
    return 0


def _open_tty():
    try:
        return open("/dev/tty", "r+")
    except OSError:
        return None


if __name__ == "__main__":
    sys.exit(main())
