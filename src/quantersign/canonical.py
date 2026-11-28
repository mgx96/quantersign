"""Turn an intent into one exact sequence of bytes.

A signature covers bytes, not meaning. If two programs could write the same
intent as different bytes (key order, spacing, 100 vs 100.0), a valid
signature could fail to verify, or worse, two different readings could share
one signature. So we allow only simple types and always write them the same
way: sorted keys, no spaces, UTF-8.

Floats are banned on purpose. Money is always USD, written as an integer
number of cents: 10000 means $100.00.
"""

import json
from typing import Any


def canonical_bytes(value: Any) -> bytes:
    _check(value, path="$")
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise TypeError(f"{path}: floats are not allowed, use an integer or a string")
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise TypeError(f"{path}: type {type(value).__name__} is not allowed")
