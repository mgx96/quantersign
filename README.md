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
tests/           one test per attack
examples/        agent_demo.py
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
2. MCP gateway: wrap any agent's tools so calls without a valid signed intent are refused, with no change to the agent.
3. Approver: a small app or web page where the user sees and signs proposed intents.
4. Delegation and countersignatures: the user signs a bounded mandate ("up to $500 per day to these payees"), agents countersign each hop for an audit trail.
5. Website explaining the problem, the solution and the algorithm choice.
