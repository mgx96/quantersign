# Quantersign

Quantersign: post-quantum countersignatures for AI agents.

## The idea

Signing chat messages does not stop prompt injection, because the model itself cannot check a signature. So Quantersign puts the check somewhere else.

1. The agent proposes a structured action, for example `{"action": "transfer", "amount": 100, "currency": "SEK", "to": "Malmo"}`.
2. The user's device shows the action and signs those exact parameters, together with a nonce (so it can only be used once) and an expiry time.
3. The executor, the code that actually moves money or sends email, verifies the signature before acting. Anything unsigned, changed, reused or expired is refused.

A prompt injection can still make the agent propose a bad action, but it cannot make the user's key sign it. Because the signature travels with the action, signed intents also survive across agent hops: a downstream agent or service can check the user's approval without trusting the agents in between.

The signatures are post-quantum (ML-DSA, Falcon, SLH-DSA) because authorization records can live for years, and a future quantum computer running Shor's algorithm could forge today's Ed25519 and ECDSA signatures.

## How it differs from related work

- **Google DeepMind CaMeL** defends against prompt injection inside one agent. It separates a planning model from a model that reads untrusted data and tracks where values came from. It uses no cryptography, so its guarantees end at the edge of that one system.
- **Google AP2 (Agent Payments Protocol)** uses signed mandates so a merchant can verify what the user authorized. It is built for payments and uses classical signatures. Quantersign applies the same "signed intent" idea to any agent action and uses post-quantum signatures.

## Benchmarks

Measured on an Apple M5 with liboqs 0.16.0 and liboqs-python 0.16.0.2. Times are the average of 50 runs. Ed25519 is the classical baseline (Python `cryptography` library, backed by OpenSSL).

| Algorithm | Post-quantum | Public key | Signature | Sign | Verify |
|---|---|---|---|---|---|
| Ed25519 | no | 32 B | 64 B | 0.129 ms | 0.270 ms |
| ML-DSA-44 | yes | 1312 B | 2420 B | 0.121 ms | 0.045 ms |
| Falcon-512 | yes | 897 B | about 650 to 660 B | 0.192 ms | 0.033 ms |
| SLH-DSA-SHA2-128s | yes | 32 B | 7856 B | 467 ms | 0.496 ms |

Falcon signatures vary slightly in length from one signature to the next.

## Running it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install liboqs-python cryptography
export OQS_INSTALL_PATH=/opt/homebrew   # where Homebrew installed liboqs
python sizes.py
python speed.py
```

## Files

- `sign_verify.py`: sign a message with Ed25519 and reject a tampered one.
- `ml_dsa_test.py`: the same with ML-DSA-44.
- `list_algorithms.py`: list the signature algorithms liboqs supports.
- `sizes.py`: public key and signature sizes.
- `speed.py`: sign and verify timings.
