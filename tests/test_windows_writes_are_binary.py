"""Every low-level write in the product asks for binary mode.

On Windows `os.open` opens in TEXT mode unless O_BINARY is given, and `os.write` then turns every
"\\n" byte into "\\r\\n". The OAuth store's key file was written that way: a random 32-byte key with
a newline byte in it (about one key in eight) landed as 33 or more bytes, the next process found a
file that was not 32 bytes, made a NEW key, and the stored sign-in could no longer be decrypted
(Windows run 45696315378: "a stored sign-in exists but cannot be decrypted (its key changed or was
lost)" straight after signing in).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import mcpgawk
from mcpgawk import oauth_login

SRC = Path(mcpgawk.__file__).resolve().parent.parent
#: Opens that carry no data: lock files, the null device, the terminal, an empty-file create.
NO_DATA = ('os.open("/dev/tty"', "os.open(os.devnull", "os.open(lock_path", '.lock"', "lock_fd = os.open(",
           "_os.close(_os.open(path")


def test_every_data_open_is_binary():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        if "_bundled" in path.parts:
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if re.search(r"\bos\.open\(", code) and "_BINARY" not in code \
                    and not any(k in code for k in NO_DATA):
                offenders.append(f"{path.relative_to(SRC).as_posix()}:{n}")
    assert not offenders, ("these open a file for data without O_BINARY, which is text mode on "
                           "Windows:\n  " + "\n  ".join(offenders))


def test_a_key_with_newline_bytes_is_stored_as_it_is_and_read_back(tmp_path, monkeypatch):
    """The exact case: on Windows the old writer stored 64 bytes for this key, and the next
    process made a new one."""
    monkeypatch.setenv("GAWK_OAUTH_STORE", str(tmp_path))
    monkeypatch.setenv("GAWK_OAUTH_KEY_BACKEND", "file")
    monkeypatch.setattr(os, "urandom", lambda n: b"\n" * n)
    oauth_login._reset_store_key_cache()
    try:
        first = oauth_login._store_key()
        assert (tmp_path / ".store-key").read_bytes() == b"\n" * 32
        monkeypatch.setattr(os, "urandom", lambda n: b"\x01" * n)   # a NEW key would be this
        oauth_login._reset_store_key_cache()                        # as a second process starts
        assert oauth_login._store_key() == first, "the next process made a new key: signed out"
    finally:
        oauth_login._reset_store_key_cache()
