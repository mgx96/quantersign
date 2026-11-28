"""Which signature algorithms Quantersign accepts.

ML-DSA-44 is the default: a NIST standard (FIPS 204), fast to sign and verify,
and simple to implement safely. See README for the full reasoning.
"""

DEFAULT_ALGORITHM = "ML-DSA-44"

SUPPORTED_ALGORITHMS = frozenset(
    {
        "ML-DSA-44",               # default, lattice, FIPS 204
        "ML-DSA-65",               # same family, higher security level
        "Falcon-512",              # lattice, smallest signatures
        "SLH_DSA_PURE_SHA2_128S",  # hash-based, most conservative, slow signing
    }
)


def check_algorithm(name: str) -> str:
    if name not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"unsupported algorithm {name!r}")
    return name
