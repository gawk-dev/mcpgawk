"""stdout and stderr as UTF-8 with plain "\\n", for every CLI entry point (W3 Windows classes 3 and 16).

On Windows a piped stdout uses the console code page (cp1252): the first ✓, → or ● printed raised
UnicodeEncodeError and the command died mid-report (45 Windows CI failures). Text-mode stdout also
turns "\\n" into "\\r\\n", which put CRLF onto the MCP stdio wire `mcpgawk wrap` forwards byte for byte.
A POSIX process in the C locale has the same encoding failure.

Called first thing in each `main`. `reconfigure` exists only on a TextIOWrapper: a replaced stream (a
test's capture, an embedding host) is left alone.
"""
from __future__ import annotations

import sys


def utf8_streams() -> None:
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "").replace("_", "")
        try:
            if enc != "utf8":
                reconfigure(encoding="utf-8", errors="replace")
            if name == "stdout" and sys.platform == "win32":
                reconfigure(newline="\n")
        except (ValueError, OSError, AttributeError):    # a detached buffer: nothing to change
            pass
