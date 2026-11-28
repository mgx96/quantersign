import oqs


def print_signature_details(algorithm, public_key, signature, valid):
    print(f"Algorithm: {algorithm}")
    print(f"Public Key Size: {len(public_key)} bytes")
    print(f"Signature Size: {len(signature)} bytes")
    print(f"Valid: {valid}")
    print()


algorithms = ["ML-DSA-44", "SLH_DSA_PURE_SHA2_128S", "Falcon-512"]
message = "Send 100kr to Malmö".encode("utf-8")

for algo in algorithms:
    with oqs.Signature(algo) as signer:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        valid = signer.verify(message, signature, public_key)
        print_signature_details(algo, public_key, signature, valid)

# Ed25519 baseline (classical, not post-quantum)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

private_key = Ed25519PrivateKey.generate()
ed_public_key = private_key.public_key()
signature = private_key.sign(message)
try:
    ed_public_key.verify(signature, message)
    valid = True
except InvalidSignature:
    valid = False
print_signature_details("Ed25519", ed_public_key.public_bytes_raw(), signature, valid)
