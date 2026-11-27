"""The program a launch command names: one rule, the same one the verify engine uses.

`command.rsplit("/", 1)[-1]` reads `C:\\Program Files\\nodejs\\npx.cmd` as an unknown program, so on
Windows a server launched that way was "not recognised" and its supply-chain check was skipped
without a word. The TypeScript engine had the same rule in four files (2026-11-26); this is its
Python twin, and tests/test_the_program_name_rule.py holds the two to the same answers.

- The last path segment, split on either separator.
- A Windows program suffix (.exe, .cmd, .bat) is dropped, and only then is the case folded:
  Windows names are case-insensitive, a POSIX `Node` is a different file from `node`.
"""
from __future__ import annotations

import re

_SUFFIX = re.compile(r"^(.+)\.(exe|cmd|bat)$", re.IGNORECASE)


def program_name(command: str) -> str:
    last = re.split(r"[\\/]", command)[-1]
    m = _SUFFIX.match(last)
    return m.group(1).lower() if m else last
