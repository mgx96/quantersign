import oqs

data = "Send 100kr to Malmö".encode("utf-8")
tampered = "Send 100kr to Malmo".encode("utf-8")

with oqs.Signature("ML-DSA-44") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(data)

with oqs.Signature("ML-DSA-44") as verifier:
    correct = verifier.verify(data, signature, public_key)
    incorrect = verifier.verify(tampered, signature, public_key)

print(f"Public Key Length: {len(public_key)}")
print(f"Signature Length: {len(signature)}")
print(f"Verification Result: {correct}")
print(f"Verification Result (Tampered): {incorrect}")