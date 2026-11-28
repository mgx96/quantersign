import time
import oqs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

N = 50
message = "Send 100kr to Malmö".encode("utf-8")
algorithms = ["ML-DSA-44", "SLH_DSA_PURE_SHA2_128S", "Falcon-512"]

for algo in algorithms:

    # Signing benchmark
    with oqs.Signature(algo) as signer:
        public_key = signer.generate_keypair()
        start_time = time.perf_counter()
        for _ in range(N):
            signature = signer.sign(message)
        elapsed_time = time.perf_counter() - start_time
        sign_ms = elapsed_time / N * 1000  # Convert to milliseconds
        print(f"Algorithm: {algo}, Signing Time: {sign_ms:.3f} ms")

        # Verification benchmark
        with oqs.Signature(algo) as verifier:
            start_time = time.perf_counter()
            for _ in range(N):
                valid = verifier.verify(message, signature, public_key)
            elapsed_time = time.perf_counter() - start_time
            verify_ms = elapsed_time / N * 1000  # Convert to milliseconds
            print(f"Algorithm: {algo}, Verification Time: {verify_ms:.3f} ms, Valid: {valid}")

# Ed25519 baseline (classical, not post-quantum)
private_key = Ed25519PrivateKey.generate()
public_key = private_key.public_key()

start_time = time.perf_counter()
for _ in range(N):
    signature = private_key.sign(message)
elapsed_time = time.perf_counter() - start_time
sign_ms = elapsed_time / N * 1000  # Convert to milliseconds
print(f"Algorithm: Ed25519, Signing Time: {sign_ms:.3f} ms")

start_time = time.perf_counter()
for _ in range(N):
    public_key.verify(signature, message)  # raises InvalidSignature if bad
elapsed_time = time.perf_counter() - start_time
verify_ms = elapsed_time / N * 1000  # Convert to milliseconds
print(f"Algorithm: Ed25519, Verification Time: {verify_ms:.3f} ms, Valid: True")
