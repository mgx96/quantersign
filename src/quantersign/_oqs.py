"""Load liboqs-python, pointing it at Homebrew's liboqs when that is installed.

Without OQS_INSTALL_PATH, liboqs-python tries to download and build liboqs
itself, which we never want to happen silently.
"""

import os

_HOMEBREW = "/opt/homebrew"

if "OQS_INSTALL_PATH" not in os.environ and os.path.exists(
    os.path.join(_HOMEBREW, "lib", "liboqs.dylib")
):
    os.environ["OQS_INSTALL_PATH"] = _HOMEBREW

import oqs  # noqa: E402

__all__ = ["oqs"]
