"""Load liboqs-python safely.

Two fixes happen here:
1. Point it at Homebrew's liboqs when that is installed. Without
   OQS_INSTALL_PATH, liboqs-python tries to download and build liboqs itself,
   which we never want to happen silently.
2. liboqs-python logs a line to stdout when it loads. The MCP gateway speaks
   to the agent over stdout, so that line would corrupt the conversation. We
   send it to stderr instead.
"""

import contextlib
import os
import sys

_HOMEBREW = "/opt/homebrew"

if "OQS_INSTALL_PATH" not in os.environ and os.path.exists(
    os.path.join(_HOMEBREW, "lib", "liboqs.dylib")
):
    os.environ["OQS_INSTALL_PATH"] = _HOMEBREW

with contextlib.redirect_stdout(sys.stderr):
    import oqs  # noqa: E402

__all__ = ["oqs"]
