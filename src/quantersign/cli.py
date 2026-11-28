"""The `quantersign` command.

    quantersign keygen              make the device signing key
    quantersign pending             list actions waiting for approval
    quantersign approve [ID]        review and sign them
    quantersign reject ID           refuse one
    quantersign gateway CONFIG      run the MCP gateway for local agents (stdio)
    quantersign gateway CONFIG --http   run it as a URL for cloud agents
    quantersign token               make the secret token HTTP agents must send
    quantersign relay               let your phone reach the approval queue over Wi-Fi
    quantersign pair                pair the Quantersign Approver app on your phone
    quantersign devices             list paired phones
    quantersign unpair KEY_ID       stop trusting a phone
    quantersign mandate propose FILE   ask to approve a standing permission (see examples/bank/bills_mandate.json)
    quantersign mandate list        show standing permissions and today's spending
    quantersign mandate revoke ID   withdraw a standing permission at once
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
from .describe import describe, describe_mandate, usd
from .devices import CONFIRMED, DeviceRegistry, fingerprint
from .keys import SigningKey
from .mandate import Mandate
from .mandate_store import MandateStore

KEY_FILE = "device.key"
PUBLIC_KEY_FILE = "device.pub.json"
QUEUE_FILE = "approvals.db"
MANDATES_FILE = "mandates.db"
DEVICES_FILE = "devices.db"
RELAY_PORT = 8788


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

    p = sub.add_parser("relay", help="serve the approval queue to your phone over Wi-Fi")
    p.add_argument("--host", default="0.0.0.0", help="address to listen on (default: all, so the phone can reach it)")
    p.add_argument("--port", type=int, default=RELAY_PORT)

    p = sub.add_parser("pair", help="pair the phone approver app")
    p.add_argument("--url", help="relay address the phone should use (default: this computer's Wi-Fi address)")

    sub.add_parser("devices", help="list paired phones")

    p = sub.add_parser("mandate", help="standing permissions with limits")
    msub = p.add_subparsers(dest="mandate_command", required=True)
    mp = msub.add_parser("propose", help="ask to approve a standing permission")
    mp.add_argument("file", help='JSON: {"audience": ..., "days": 30, "actions": {...}}')
    msub.add_parser("list", help="show standing permissions")
    mr = msub.add_parser("revoke", help="withdraw a standing permission")
    mr.add_argument("id")

    p = sub.add_parser("unpair", help="stop trusting a phone")
    p.add_argument("key_id")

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
    if args.command == "relay":
        return relay(home, args.host, args.port)
    if args.command == "pair":
        return pair(home, args.url)
    if args.command == "devices":
        return devices(home)
    if args.command == "unpair":
        ok = DeviceRegistry(str(home / DEVICES_FILE)).remove(args.key_id)
        print("Removed." if ok else "No such device.")
        return 0 if ok else 1
    if args.command == "mandate":
        return mandate_command(home, args)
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
        print(describe_mandate(request.mandate) if request.kind == "mandate" else describe(request.intent))
        print()
    return 0


def approve(home: Path, only_id: str | None) -> int:
    queue = ApprovalQueue(str(home / QUEUE_FILE))
    requests = queue.pending()
    if only_id:
        requests = [r for r in requests if r.id == only_id]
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
    mandates = MandateStore(str(home / MANDATES_FILE))
    with tty:
        for request in requests:
            if request.kind == "mandate":
                print("\n" + describe_mandate(request.mandate))
            else:
                print("\n" + describe(request.intent))
                if request.intent.expires_at <= time.time():
                    queue.reject(request.id)
                    print("Expired, rejected.")
                    continue
            print("Approve and sign? [y/N] ", end="", flush=True)
            answer = tty.readline().strip().lower()
            if answer != "y":
                queue.reject(request.id)
                print("Rejected.")
            elif request.kind == "mandate":
                signed = key.sign_mandate(request.mandate)
                queue.approve(signed)
                mandates.add(signed)
                print("Signed. Agents may now act within these limits.")
            else:
                queue.approve(key.sign(request.intent))
                print("Signed.")
    return 0


def mandate_command(home: Path, args) -> int:
    mandates = MandateStore(str(home / MANDATES_FILE))
    if args.mandate_command == "propose":
        spec = json.loads(Path(args.file).read_text())
        mandate = Mandate.create(spec["audience"], spec["actions"], days=int(spec.get("days", 30)),
                                 delegate=spec.get("delegate"))
        ApprovalQueue(str(home / QUEUE_FILE)).submit(mandate)
        print(describe_mandate(mandate))
        print("\nSent for approval. Approve it on your phone or with `quantersign approve`.")
        return 0
    if args.mandate_command == "revoke":
        mandates.revoke(args.id)
        print(f"Revoked {args.id}. Executors using this state folder refuse it from now on.")
        return 0
    found = mandates.all()
    if not found:
        print("No standing permissions.")
    today = time.strftime("%Y-%m-%d", time.gmtime())
    for signed, revoked in found:
        print(describe_mandate(signed.mandate))
        for action, rule in signed.mandate.actions.items():
            budget = rule.get("daily_budget")
            if budget:
                spent = mandates.spent(signed.id, today)
                text = usd(spent) if budget["param"] == "amount" else str(spent)
                print(f"Spent today on {action}: {text}")
        print("Status:   REVOKED" if revoked else "Status:   active")
        print()
    return 0


def relay(home: Path, host: str, port: int) -> int:
    import uvicorn

    from .relay import build_relay

    app = build_relay(
        ApprovalQueue(str(home / QUEUE_FILE)),
        DeviceRegistry(str(home / DEVICES_FILE)),
        MandateStore(str(home / MANDATES_FILE)),
    )
    print(f"Relay listening on port {port}. Phones on this Wi-Fi can reach it at {_lan_url(port)}")
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0


def pair(home: Path, url: str | None) -> int:
    import segno

    tty = _open_tty()
    if tty is None:
        print("quantersign pair needs a terminal. Run it yourself in a terminal window.", file=sys.stderr)
        return 1
    registry = DeviceRegistry(str(home / DEVICES_FILE))
    code = registry.new_pairing_code()
    from urllib.parse import urlencode

    link = "quantersign://pair?" + urlencode({"relay": url or _lan_url(RELAY_PORT), "code": code})
    print("Make sure `quantersign relay` is running, then scan this with the Quantersign Approver app:\n")
    segno.make(link, error="m").terminal(compact=True)
    print(f"\nOr paste this link into the app:\n{link}\n")
    print("Waiting for the phone (10 minutes)...")
    deadline = time.time() + 600
    device = None
    while time.time() < deadline:
        device = registry.claimed_with(code)
        if device is not None:
            break
        time.sleep(0.5)
    if device is None:
        print("No phone paired in time.")
        return 1
    with tty:
        print(f"\nPhone \"{device.name}\" wants to pair with an {device.public_key.algorithm} key.")
        print(f"Fingerprint: {fingerprint(device.key_id)}")
        print("Does the phone show exactly the same fingerprint? [y/N] ", end="", flush=True)
        if tty.readline().strip().lower() != "y":
            registry.remove(device.key_id)
            print("Not paired.")
            return 1
    registry.confirm(device.key_id)
    print("Paired. The gateway now trusts approvals signed by this phone.")
    return 0


def devices(home: Path) -> int:
    found = DeviceRegistry(str(home / DEVICES_FILE)).devices()
    if not found:
        print("No paired phones. Run `quantersign pair`.")
    for d in found:
        state = "trusted" if d.status == CONFIRMED else "waiting for confirmation"
        print(f"{d.name}  {d.public_key.algorithm}  {state}\n  key id {d.key_id}")
    return 0


def _lan_url(port: int) -> str:
    """This computer's address on the local network, as the phone would see it.

    On a Mac this is its Bonjour name (for example malek-mac.local), which iOS
    lets apps reach over plain HTTP on your home network.
    """
    import socket
    import subprocess

    if sys.platform == "darwin":
        try:
            name = subprocess.run(
                ["scutil", "--get", "LocalHostName"], capture_output=True, text=True, timeout=2
            ).stdout.strip()
            if name:
                return f"http://{name}.local:{port}"
        except (OSError, subprocess.SubprocessError):
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.168.0.1", 9))  # no packet is sent; this only picks the right network card
            ip = s.getsockname()[0]
        except OSError:
            ip = "127.0.0.1"
    return f"http://{ip}:{port}"


def _open_tty():
    try:
        return open("/dev/tty", "r+")
    except OSError:
        return None


if __name__ == "__main__":
    sys.exit(main())
