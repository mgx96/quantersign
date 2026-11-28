"""The MCP gateway: Quantersign as a plugin for any agent.

The agent connects to the gateway instead of to the real tool server. The
gateway shows the agent the same tools, but every guarded tool call must carry
the user's signature before it is passed on.

    agent  --->  gateway  --->  real tool server (bank, email, ...)
                    |
                    +--> approval queue <--- user's approver

When the agent calls a guarded tool without a signature, the gateway first
looks for a standing permission (mandate) the user signed that covers the call.
If one does, and its daily budget allows it, the call goes through at once.
Otherwise the gateway turns the call into an Intent, puts it in the approval
queue and waits. Once the user signs, the gateway verifies the signature like
any executor and calls the real tool with the signed parameters only.
"""

import json
from typing import Any, Iterable, Optional

import anyio
import jsonschema
from mcp import Client, types
from mcp.server.lowlevel import Server

from .approvals import APPROVED, REJECTED, ApprovalQueue
from .errors import Refused
from .executor import Executor
from .intent import Intent
from .mandate import RuleViolation
from .signed import SignedIntent

# The extra argument an agent may add to a guarded call: either the id of an
# approval request, or a full signed intent (for example one that arrived from
# another agent).
SIGNATURE_ARG = "_quantersign"


class Gateway:
    def __init__(
        self,
        upstream: Client,
        upstream_name: str,
        executor: Executor,
        approvals: ApprovalQueue,
        unsigned_ok: Iterable[str] = (),
        approval_timeout_seconds: float = 120,
        intent_ttl_seconds: int = 300,
        poll_seconds: float = 0.25,
    ):
        self.upstream = upstream
        self.upstream_name = upstream_name
        self.executor = executor
        self.approvals = approvals
        self.unsigned_ok = set(unsigned_ok)
        self.approval_timeout = approval_timeout_seconds
        self.intent_ttl = intent_ttl_seconds
        self.poll = poll_seconds
        self._tools: dict[str, types.Tool] = {}

    def action_name(self, tool: str) -> str:
        return f"{self.upstream_name}.{tool}"

    async def load_tools(self) -> None:
        """Ask the real server for its tools and register the guarded ones."""
        self._tools = {t.name: t for t in (await self.upstream.list_tools()).tools}
        for name, tool in self._tools.items():
            if name not in self.unsigned_ok:
                self.executor.register(self.action_name(name), check_params=_schema_check(tool.input_schema))

    def server(self) -> Server:
        return Server(
            "quantersign-gateway",
            instructions=(
                "Some tools need the user's signed approval. If a call returns "
                "'approval required', tell the user, wait for them to approve, then "
                f"call the same tool again with {SIGNATURE_ARG} set to the request id."
            ),
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    # --- MCP handlers -----------------------------------------------------

    async def _list_tools(self, ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[self._exported(t) for t in self._tools.values()])

    async def _call_tool(self, ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        name = params.name
        args = dict(params.arguments or {})
        if name not in self._tools:
            return _error(f"unknown tool {name}")
        if name in self.unsigned_ok:
            return await self.upstream.call_tool(name, args)

        token = args.pop(SIGNATURE_ARG, None)
        if token is None:
            covered = await self._try_mandates(name, args)
            if covered is not None:
                return covered
            signed_or_message = await self._request_approval(name, args)
        else:
            signed_or_message = self._load_signed(token, args)
        if isinstance(signed_or_message, types.CallToolResult):
            return signed_or_message
        signed: SignedIntent = signed_or_message

        if signed.intent.action != self.action_name(name):
            return _error(f"REFUSED: this approval is for {signed.intent.action}, not {self.action_name(name)}")
        try:
            intent = self.executor.verify(signed)
        except Refused as e:
            return _error(f"REFUSED ({e.reason.value}) {e.detail}".strip())

        # Only the signed parameters ever reach the real tool.
        return await self.upstream.call_tool(name, intent.params)

    # --- helpers ----------------------------------------------------------

    async def _try_mandates(self, name: str, args: dict) -> Optional[types.CallToolResult]:
        """Run the call under a stored mandate if one covers it. None if none does."""
        action = self.action_name(name)
        for mandate in self.executor.mandates.active(self.executor.audience, int(self.executor.clock())):
            try:
                mandate.mandate.check(action, args)
            except (RuleViolation, TypeError, ValueError):
                continue  # this mandate does not cover the call; try the next one
            try:
                intent = Intent.create(action, args, audience=self.executor.audience, ttl_seconds=self.intent_ttl)
                intent = self.executor.verify_under_mandate(intent, mandate)
            except (Refused, TypeError):
                continue  # for example the budget is used up: fall back to asking the user
            result = await self.upstream.call_tool(name, intent.params)
            note = types.TextContent(
                type="text", text=f"(Approved by your standing permission {mandate.id}, no prompt needed.)"
            )
            return result.model_copy(update={"content": list(result.content) + [note]})
        return None

    def _exported(self, tool: types.Tool) -> types.Tool:
        """The tool as the agent sees it."""
        if tool.name in self.unsigned_ok:
            return tool
        schema = json.loads(json.dumps(tool.input_schema))
        schema.setdefault("properties", {})[SIGNATURE_ARG] = {
            "type": "string",
            "description": "Approval request id, or a signed intent. Leave out on the first call.",
        }
        note = "Requires the user's signed approval (Quantersign)."
        description = f"{tool.description}\n\n{note}" if tool.description else note
        return tool.model_copy(update={"input_schema": schema, "description": description})

    async def _request_approval(self, name: str, args: dict) -> SignedIntent | types.CallToolResult:
        action = self.action_name(name)
        try:
            intent = Intent.create(action, args, audience=self.executor.audience, ttl_seconds=self.intent_ttl)
            self.executor.check_params(action, intent.params)
        except TypeError as e:  # floats and other values a signature cannot cover
            return _error(f"REFUSED (bad_params) {e}")
        except Refused as e:
            return _error(f"REFUSED ({e.reason.value}) {e.detail}")

        request_id = self.approvals.submit(intent)
        with anyio.move_on_after(self.approval_timeout):
            while True:
                request = self.approvals.get(request_id)
                if request.status == APPROVED:
                    return request.signed
                if request.status == REJECTED:
                    return _error("REFUSED: the user rejected this action.")
                await anyio.sleep(self.poll)
        return _approval_required(request_id, intent)

    def _load_signed(self, token: Any, args: dict) -> SignedIntent | types.CallToolResult:
        if not isinstance(token, str):
            return _error(f"REFUSED (malformed) {SIGNATURE_ARG} must be a string")
        if token.lstrip().startswith("{"):
            try:
                signed = SignedIntent.from_json(token)
            except (ValueError, TypeError, KeyError) as e:
                return _error(f"REFUSED (malformed) {e}")
        else:
            request = self.approvals.get(token)
            if request is None:
                return _error(f"REFUSED: no approval request {token}")
            if request.status == REJECTED:
                return _error("REFUSED: the user rejected this action.")
            if request.status != APPROVED:
                return _approval_required(token, request.intent)
            signed = request.signed
        # The agent may repeat the arguments, but they must be exactly what was signed.
        if args and args != signed.intent.params:
            return _error("REFUSED (bad_params) arguments differ from what the user signed")
        return signed


def _schema_check(schema: dict):
    """Parameters must fit the tool's JSON schema and use only known names."""
    validator = jsonschema.Draft202012Validator(schema)
    known = set(schema.get("properties", {}))

    def check(params: dict) -> None:
        unknown = set(params) - known
        if unknown:
            raise ValueError(f"unknown parameters: {', '.join(sorted(unknown))}")
        error = jsonschema.exceptions.best_match(validator.iter_errors(params))
        if error is not None:
            raise ValueError(error.message)

    return check


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _approval_required(request_id: str, intent: Intent) -> types.CallToolResult:
    summary = json.dumps(intent.params, sort_keys=True)
    return _error(
        f"Approval required. Request id: {request_id}\n"
        f"Action: {intent.action} {summary}\n"
        "Ask the user to approve it on their device (quantersign approve), then call "
        f"this tool again with {SIGNATURE_ARG}=\"{request_id}\"."
    )
