# Quantersign

Quantersign: post-quantum countersignatures for AI agents.

## The idea

Signing chat messages does not stop prompt injection, because the model itself cannot check a signature. So Quantersign puts the check somewhere else.

1. The agent proposes a structured action, for example `{"action": "payments.transfer", "params": {"amount": 10000, "currency": "USD", "to": "City Power"}}`.
2. The user's device shows the action and signs those exact parameters, together with a nonce (so it can only be used once) and an expiry time.
3. The executor, the code that actually moves money or sends email, verifies the signature before acting. Anything unsigned, changed, reused, expired or meant for another executor is refused.

A prompt injection can still make the agent propose a bad action, but it cannot make the user's key sign it. Because the signature travels with the action, signed intents also survive across agent hops: a downstream agent or service can check the user's approval without trusting the agents in between.

The signatures are post-quantum because authorization records can live for years, and a future quantum computer running Shor's algorithm could forge today's Ed25519 and ECDSA signatures.

## How it works

```
  agent                      user's device                 executor
  -----                      -------------                 --------
  proposes Intent  ------>   shows it, user approves
                             signs with ML-DSA-44
  carries SignedIntent <---  (key never leaves device)
  (any number of hops)
  hands it over  ----------------------------------------> 1. trusted key?
                                                           2. algorithm matches?
                                                           3. signature valid?
                                                           4. meant for me?
                                                           5. not expired?
                                                           6. action allowed?
                                                           7. params fit?
                                                           8. nonce unused?
                                                           then runs the action
                                                           with the signed params
```

Money is always USD, written as whole cents (`10000` is $100.00), because decimal numbers can be written as different bytes.

The executor never takes parameters from the agent. It runs the action with the parameters inside the signature, so what runs is exactly what the user approved.

## Using the SDK

```python
from quantersign import Executor, Intent, SigningKey, TrustStore

# On the user's device
phone_key = SigningKey.generate()                 # ML-DSA-44

# On the executor
trust = TrustStore()
trust.add(phone_key.public_key, name="malek-phone")
bank = Executor(audience="bank", trust=trust)

@bank.action("payments.transfer")
def transfer(amount, currency, to):
    ...

# Agent proposes, user signs, executor runs
intent = Intent.create("payments.transfer",
                       {"amount": 10000, "currency": "USD", "to": "City Power"},
                       audience="bank")
signed = phone_key.sign(intent)
bank.run(signed.to_json())        # raises Refused(reason) if anything is off
```

Run the full attack story with `python examples/agent_demo.py`.

## Plugging it into any agent: the MCP gateway

Most agents (Claude Code, Claude Desktop, Cursor and others) call tools over MCP. The gateway sits between the agent and a real MCP tool server. The agent sees the same tools, but every guarded call needs your signature first. Neither the agent nor the tool server needs any change.

```
  agent  --->  quantersign gateway  --->  real tool server (bank, email, ...)
                      |
                      +--->  approval queue  <---  you: quantersign approve
```

1. The agent calls a guarded tool, for example `transfer`.
2. The gateway turns the call into an intent and puts it in the approval queue.
3. You run `quantersign approve` in your own terminal, read the action and sign it.
4. The gateway verifies your signature and calls the real tool with the signed parameters only. If you take longer than the wait time, the agent gets a request id and calls again with `_quantersign` set to it.

Try it with the demo bank in Claude Code:

```bash
quantersign keygen
```

```bash
claude mcp add demo-bank -- "$PWD/.venv/bin/quantersign" gateway "$PWD/examples/bank/gateway.toml"
```

Then ask Claude to pay $100 to City Power, and approve it in another terminal:

```bash
quantersign approve
```

### Cloud agents: HTTP mode

Local agents start the gateway as a program. Cloud agents (ChatGPT, Grok, and Claude, Gemini or OpenAI models called through their APIs) connect to a URL instead. For them, run the gateway over HTTP:

```bash
quantersign token
```

```bash
quantersign gateway examples/bank/gateway.toml --http
```

It listens on `http://127.0.0.1:8787/mcp`. Every request must carry the header `Authorization: Bearer <token>`, or it is refused before it reaches the gateway. The token decides who may talk to the gateway. Your signature still decides what may run, so even an agent with the token cannot move money without you.

A cloud agent cannot reach `127.0.0.1` on your laptop. To use it from the cloud, put the gateway behind an HTTPS address (a tunnel or a server) and add that hostname to `allowed_hosts` in the `[http]` section. Requests naming any other hostname are refused, which blocks DNS rebinding attacks from web pages.

Two rules make this safe:

- **The agent must only reach the tool server through the gateway.** If it can call the bank directly, the gateway protects nothing.
- **The signing key must live where the agent cannot reach it.** `quantersign approve` refuses to run without a real terminal, which stops an agent from running it, but on one laptop that is only a speed bump. The real boundary is the iPhone approver below.

## The approver on your iPhone or Mac

Your signing key should never sit on the same computer as the agent. The Quantersign Approver app keeps it on your phone, inside the Secure Enclave: a separate chip in the iPhone that creates the key, never lets it out (not even to the app), and only signs after Face ID. Apple's CryptoKit offers ML-DSA-65 there from iOS 26, so phones use ML-DSA-65 instead of ML-DSA-44.

```
  agent ---> gateway ---> bank
               |
          approval queue <--- relay <--- Wi-Fi ---> iPhone app (key in Secure Enclave, Face ID)
```

1. `quantersign relay` lets the phone reach the approval queue over your Wi-Fi.
2. `quantersign pair` shows a QR code. Scan it with the iPhone Camera, and the app makes its key and sends the public key. Both screens then show a fingerprint. You confirm on the computer only if they match, which stops anyone else on your Wi-Fi from pairing their key with your code.
3. When an agent asks for a guarded action, the phone shows it in plain words. Approve with Face ID, and the gateway runs it.

**What you see is what you sign.** The phone receives the intent's exact bytes. It parses them, shows what it parsed, encodes that again with the same rules as the Python code, and signs only if the result is identical. It also refuses decimals, duplicate keys and anything else Python would not write, and warns when a name uses lookalike letters (a Cyrillic "С" in "City Power"). Tests feed the Swift code bytes made by Python and check that both agree byte for byte.

**The relay is only a messenger.** It cannot approve anything: the gateway checks every signature against the phone's public key before acting.

The same app runs on Apple silicon Macs (macOS 26 or later), with the key in the Mac's Secure Enclave and Touch ID instead of Face ID. On a Mac you paste the pairing link instead of scanning it. A phone is still the better approver: the key is equally safe on both, but the agent shares the Mac's screen and could try to show you something misleading, while it cannot touch your phone's screen.

To run it, open `approver-ios/Approver.xcodeproj` in Xcode and pick a destination:
- **My Mac:** press Run.
- **Your iPhone (iOS 26 or later):** choose your Apple ID under Signing & Capabilities, connect the phone, and press Run.
- **Simulator:** works too, but it has no Secure Enclave, so the app uses a software key there and says so on screen.

## Standing permissions (mandates) and agent hops

Approving every $20 bill gets tiring, and tired people approve anything. A mandate is a standing permission you sign once, with limits:

```
STANDING PERMISSION (agents may act without asking you, within these limits)
For:      demo-bank-gateway
Who:      any agent connected to it
May:      bank.transfer
  to:       one of City Power, Acme Rentals
  currency: exactly USD
  amount:   at least $0.01 USD, at most $200.00 USD each
  per day:  at most $500.00 USD in total
Until:    2026-12-28 (30 days)
```

- **Deny by default.** Every parameter must be named in the rule, or the action does not fit. `{"any": true}` allows anything on purpose, and the approver app warns about it.
- **Budgets are counted by the executor**, in one database transaction, so two requests at the same moment cannot both squeeze under the limit.
- **The gateway checks mandates first.** If one covers a call and the budget allows it, the call goes through with no prompt. Otherwise you get asked as before.
- **Revoke at any time** with `quantersign mandate revoke ID`. It takes effect on the next request.
- **A mandate can name one agent.** That agent signs each intent with its own key and carries the mandate along, through any number of hops. Another agent holding the same mandate gets nothing.
- **Different labels for different signatures.** Intents, mandates and countersignatures are each signed with their own domain label, so a signature on one can never be passed off as another.

Agents that pass an intent along can **countersign** it: "I handled this." Each countersignature covers the intent and every hop before it, so hops cannot be reordered or removed from the middle. They authorize nothing; they are the audit trail.

Every decision goes to `audit.jsonl`, with the complete signed intent and mandate for accepted ones. Anyone can check these records again years later, which is exactly why the signatures need to be post-quantum.

Try it:

```bash
python examples/mandate_demo.py
```

```bash
quantersign mandate propose examples/bank/bills_mandate.json
```

Then approve it on your phone, and `quantersign mandate list` shows it with today's spending.

## Why ML-DSA-44 is the default

| Algorithm | Post-quantum | Public key | Signature | Sign | Verify |
|---|---|---|---|---|---|
| Ed25519 | no | 32 B | 64 B | 0.129 ms | 0.270 ms |
| ML-DSA-44 | yes | 1312 B | 2420 B | 0.121 ms | 0.045 ms |
| Falcon-512 | yes | 897 B | about 650 to 660 B | 0.192 ms | 0.033 ms |
| SLH-DSA-SHA2-128s | yes | 32 B | 7856 B | 467 ms | 0.496 ms |

Measured on an Apple M5 with liboqs 0.16.0, average of 50 runs (`benchmarks/`).

- **ML-DSA-44** is a finished NIST standard (FIPS 204), signs and verifies faster than Ed25519 here, and uses only integer arithmetic, so it is easy to implement safely on phones. 2.4 KB per approval is nothing for an action a human approves.
- **Falcon-512** has signatures almost 4 times smaller, but signing needs careful floating-point math that is hard to make leak-free on devices, and its standard (FN-DSA, FIPS 206) is not final yet. Supported as an option for size-critical setups.
- **SLH-DSA** relies only on hash functions, the most conservative assumption, but signing takes almost half a second and signatures are 7.8 KB. Too slow for every approval, a good fit later for long-lived root keys.

The executor always takes the algorithm from its own trust store, never from the incoming message, so an attacker cannot downgrade it.

## How it differs from related work

- **Google DeepMind CaMeL** defends against prompt injection inside one agent. It separates a planning model from a model that reads untrusted data and tracks where values came from. It uses no cryptography, so its guarantees end at the edge of that one system.
- **Google AP2 (Agent Payments Protocol)** uses signed mandates so a merchant can verify what the user authorized. It is built for payments and uses classical signatures. Quantersign applies the same "signed intent" idea to any agent action and uses post-quantum signatures.

## Layout

```
src/quantersign/
  intent.py      the Intent: action, params, audience, nonce, expiry
  canonical.py   turns an intent into one exact byte string
  keys.py        SigningKey (device) and PublicKey (executor)
  signed.py      SignedIntent: the JSON that travels between agents
  trust.py       which keys an executor trusts, and for which actions
  nonces.py      remembers used nonces (memory or SQLite)
  executor.py    the eight checks, then runs the action
  errors.py      every refusal reason
  approvals.py   the queue where proposed intents wait for you
  gateway.py     the MCP gateway
  gateway_runner.py   start the gateway over stdio or HTTP (with token check)
  config.py      the gateway TOML file
  cli.py         the quantersign command
  describe.py    shows an intent in plain words before you sign
  devices.py     paired phones and pairing codes
  relay.py       the Wi-Fi API the phone talks to
  mandate.py     standing permissions and their rules
  mandate_store.py   stored mandates, revocations and daily spending
  audit.py       the audit log
approver-ios/
  Approver/      the iPhone and Mac app (SwiftUI, Secure Enclave, Face ID / Touch ID)
  QuantersignKit/  the app's core: canonical bytes, display, signing, relay client
tests/           one test per attack, the gateway over stdio and HTTP, and Python vs Swift byte checks
examples/        agent_demo.py, mandate_demo.py, bank/ (demo bank server, gateway config, sample mandate)
benchmarks/      sizes.py, speed.py
experiments/     the first scripts from Milestones 1 and 2
```

## Running it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest
python examples/agent_demo.py
```

liboqs must be installed (`brew install liboqs`). Quantersign finds Homebrew's copy automatically; elsewhere set `OQS_INSTALL_PATH`.

## Roadmap

1. Core SDK: intents, signing, executor. Done.
2. MCP gateway: wrap any agent's tools so calls without a valid signed intent are refused, with no change to the agent. Done.
3. Approver on a separate device: an iPhone and Mac app with the key in the Secure Enclave and Face ID or Touch ID for every approval. The Mac version has paired for real; not yet run on a real iPhone.
4. Delegation and countersignatures: the user signs a bounded mandate ("up to $500 per day to these payees"), agents countersign each hop for an audit trail. Done.
5. Website explaining the problem, the solution and the algorithm choice.
