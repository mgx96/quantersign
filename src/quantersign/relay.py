"""The relay: a small web API your phone talks to over your Wi-Fi.

    phone  <--- Wi-Fi --->  relay  <--->  approval queue  <--->  gateway

The relay is a messenger, not a judge. It hands the phone the exact bytes of
each pending intent and passes the phone's signature back. It checks the
signature before storing it, but the gateway checks it again before acting,
so a broken or hostile relay can delay approvals but never fake one.

Endpoints (all JSON; all but /pair need `Authorization: Bearer <device token>`):
    POST /v1/pair      {code, name, algorithm, public_key}  -> {token, key_id}
    GET  /v1/device                                          -> {key_id, name, status}
    GET  /v1/pending                                         -> {requests: [{id, kind, intent | mandate}]}
    POST /v1/approve   {id, signature}
    POST /v1/reject    {id}
"""

import base64
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .algorithms import check_algorithm
from .approvals import INTENT, MANDATE, ApprovalQueue
from .canonical import canonical_bytes
from .devices import CONFIRMED, DeviceRegistry, PairingError
from .keys import PublicKey
from .mandate_store import MandateStore
from .signed import SignedIntent, SignedMandate

# The phone's Secure Enclave offers ML-DSA-65, so that is what phones pair with.
PHONE_ALGORITHMS = {"ML-DSA-65", "ML-DSA-87"}


def build_relay(queue: ApprovalQueue, registry: DeviceRegistry, mandates: MandateStore | None = None) -> Starlette:
    def error(status: int, message: str) -> JSONResponse:
        return JSONResponse({"error": message}, status_code=status)

    def device_for(request: Request, confirmed: bool = True):
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            return None
        device = registry.authenticate(header[len("Bearer ") :])
        if device is None or (confirmed and device.status != CONFIRMED):
            return None
        return device

    async def body(request: Request) -> dict:
        try:
            data = await request.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    async def pair(request: Request):
        data = await body(request)
        try:
            algorithm = check_algorithm(str(data.get("algorithm")))
            if algorithm not in PHONE_ALGORITHMS:
                raise ValueError(f"{algorithm} is not offered for phones")
            public_key = PublicKey(algorithm, base64.b64decode(str(data["public_key"]), validate=True))
            token = registry.claim(str(data["code"]), str(data.get("name") or "phone"), public_key)
        except (KeyError, ValueError, PairingError) as e:
            return error(400, str(e))
        return JSONResponse({"token": token, "key_id": public_key.key_id})

    async def device(request: Request):
        found = device_for(request, confirmed=False)
        if found is None:
            return error(401, "unknown device")
        return JSONResponse({"key_id": found.key_id, "name": found.name, "status": found.status})

    async def pending(request: Request):
        if device_for(request) is None:
            return error(401, "unknown or unconfirmed device")
        now = time.time()
        requests = []
        for item in queue.pending():
            if item.kind == INTENT and item.intent.expires_at <= now:
                queue.reject(item.id)
                continue
            # Send the exact canonical bytes. The phone parses them, shows them,
            # re-encodes what it showed, and signs only if the bytes match.
            raw = base64.b64encode(canonical_bytes(item.item.to_dict())).decode()
            requests.append({"id": item.id, "kind": item.kind, item.kind: raw})
        return JSONResponse({"requests": requests, "server_time": int(now)})

    async def approve(request: Request):
        found = device_for(request)
        if found is None:
            return error(401, "unknown or unconfirmed device")
        data = await body(request)
        item = queue.get(str(data.get("id")))
        if item is None or item.status != "pending":
            return error(404, "no such pending request")
        try:
            signature = base64.b64decode(str(data.get("signature")), validate=True)
        except ValueError:
            return error(400, "signature must be base64")
        if item.kind == MANDATE:
            signed = SignedMandate(item.mandate, found.public_key.algorithm, found.key_id, signature)
        else:
            signed = SignedIntent(item.intent, found.public_key.algorithm, found.key_id, signature)
        try:
            valid = found.public_key.verify(item.item.signing_bytes(), signature)
        except (TypeError, ValueError):
            valid = False
        if not valid:
            return error(400, "signature does not match this request")
        queue.approve(signed)
        if item.kind == MANDATE and mandates is not None:
            mandates.add(signed)
        return JSONResponse({"ok": True})

    async def reject(request: Request):
        if device_for(request) is None:
            return error(401, "unknown or unconfirmed device")
        data = await body(request)
        try:
            queue.reject(str(data.get("id")))
        except KeyError:
            return error(404, "no such pending request")
        return JSONResponse({"ok": True})

    return Starlette(
        routes=[
            Route("/v1/pair", pair, methods=["POST"]),
            Route("/v1/device", device, methods=["GET"]),
            Route("/v1/pending", pending, methods=["GET"]),
            Route("/v1/approve", approve, methods=["POST"]),
            Route("/v1/reject", reject, methods=["POST"]),
        ]
    )
