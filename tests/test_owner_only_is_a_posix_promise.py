"""Owner-only file protection is asserted where mode bits exist, and the tests that pin the helper.

Windows CI 2026-11-24 (class 6): 33 tests asserted Unix permission bits (0o600 / 0o700) on personal
files: credential stores, keys, principals, tokens, run archives. Windows has no such bits; `stat`
there reports 0o666 for every writable file and 0o777 for every directory, whatever the ACL says.

FOUNDER 2026-11-25: on Windows, owner-only protection of personal files is a STATED LIMIT for
release 0.1.95; real ACLs come later. So the mode-bit assertion is not made on Windows, and every
other assertion in those tests still runs there. On POSIX nothing is weakened: the helpers below
make exactly the comparison the tests made before.

One helper and one reason string, so the rule cannot drift between 23 copies. When ACLs land, the
Windows branch of `_check` is the single place that learns to read them.

This file is a `test_` module, not an `owner_only.py`, on purpose: public tests import it, and
`scripts/public_sync.py` ships only `test_*.py` files named in PUBLIC_TESTS (where this one is).
A plain helper sibling would pass every gate here and break collection in the public repo.

Stdlib and pytest only: it travels to the public repo, where `gawk_platform` does not exist.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

#: The one wording of the limit. Every skip and every message about it reuses this.
WINDOWS_LIMIT = ("Windows: owner-only protection of personal files is a stated limit for 0.1.95 "
                 "(ACLs later)")

#: True where permission mode bits mean something. For the few assertions a helper call does not
#: fit (a mode read from an open file descriptor, say).
POSIX_MODES = os.name != "nt"

#: For a test whose ENTIRE point is the mode bits, or whose set-up needs `chmod` to really refuse
#: access: with the mode assertion gone nothing would be left, and a pass that asserts nothing is
#: a false green. Prefer the helpers below wherever another assertion remains.
posix_modes_only = pytest.mark.skipif(not POSIX_MODES, reason=WINDOWS_LIMIT)


def _is_windows(platform: str | None) -> bool:
    return (platform or sys.platform) == "win32"


def _check(path: str | os.PathLike[str], wanted, describe: str, msg: str,
           platform: str | None) -> None:
    """The single comparison both helpers go through. Not made on Windows (the stated limit)."""
    if _is_windows(platform):
        return
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert wanted(mode), f"{msg + ': ' if msg else ''}{path} is {oct(mode)}, expected {describe}"


def assert_owner_only(path: str | os.PathLike[str], mode: int = 0o600, msg: str = "", *,
                      platform: str | None = None) -> None:
    """`path` has EXACTLY `mode`: 0o600 for a file, 0o700 for a directory, or whatever the test
    names (a user's own file whose mode must be preserved, for instance)."""
    _check(path, lambda got: got == mode, oct(mode), msg, platform)


def assert_no_group_or_other(path: str | os.PathLike[str], msg: str = "", *,
                             platform: str | None = None) -> None:
    """`path` grants nothing to group or others, whatever the owner bits are."""
    _check(path, lambda got: got & 0o077 == 0, "no group or other bits", msg, platform)


# ---- the helper itself, pinned -------------------------------------------------------------- #

@posix_modes_only
def test_a_file_others_can_read_is_refused_where_modes_exist(tmp_path: Path):
    shared = tmp_path / "shared.json"
    shared.write_text("{}", encoding="utf-8")
    shared.chmod(0o644)
    with pytest.raises(AssertionError, match="0o644"):
        assert_owner_only(shared)
    with pytest.raises(AssertionError, match="no group or other bits"):
        assert_no_group_or_other(shared, "the key file")
    shared.chmod(0o600)
    assert_owner_only(shared)
    assert_no_group_or_other(shared)


@posix_modes_only
def test_the_exact_form_checks_the_mode_it_is_given(tmp_path: Path):
    folder = tmp_path / "private"
    folder.mkdir()
    folder.chmod(0o700)
    assert_owner_only(folder, 0o700)
    assert_no_group_or_other(folder)
    with pytest.raises(AssertionError, match="expected 0o600"):
        assert_owner_only(folder)                     # a directory is never 0o600
    folder.chmod(0o755)
    assert_owner_only(folder, 0o755)
    with pytest.raises(AssertionError):
        assert_no_group_or_other(folder)


def test_on_windows_the_mode_is_not_asserted_and_the_reason_is_the_stated_limit(tmp_path: Path):
    """The Windows branch, driven here through `platform=` so it is exercised on every runner."""
    shared = tmp_path / "shared.json"
    shared.write_text("{}", encoding="utf-8")
    if POSIX_MODES:
        shared.chmod(0o644)
    assert_owner_only(shared, platform="win32")
    assert_no_group_or_other(shared, platform="win32")
    assert "stated limit" in WINDOWS_LIMIT and "0.1.95" in WINDOWS_LIMIT
    assert posix_modes_only.kwargs["reason"] is WINDOWS_LIMIT


def test_no_text_says_0600_on_windows():
    """The limit is stated where a user reads it: a path shown with its protection says the mode
    where modes exist and the limit on Windows, never "0600" there."""
    from mcpgawk import state

    assert state.owner_only_words(platform="darwin") == "0600"
    assert state.owner_only_words("mode 0600", platform="linux") == "mode 0600"
    win = state.owner_only_words("mode 0600", platform="win32")
    assert "0600" not in win and "Windows" in win and "not yet" in win
