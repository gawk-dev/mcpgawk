"""Plane phase 2, item F, I3 (docs/spec-plane-phase2-2026-12-24.md; review finding 5a, decision
D11): `mcpgawk org managed-files --check` says whether the account that runs it can write the
interpreter, the hook script or any folder above them. It used to ask only the opposite question
(can OTHER accounts read and run them). POSIX mode bits here; the Windows branch reads the
security descriptor through `win_trust` and is not measured on a real Windows machine."""
from __future__ import annotations

import os
import sys

import pytest

from mcpgawk import guard, hook_access, org_check

posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX mode bits")


@posix_only
def test_a_file_this_account_can_write_is_said(tmp_path):
    f = tmp_path / "hook.py"
    f.write_text("")
    assert hook_access.this_account_can_write(str(f)) == f"{os.path.realpath(f)} can be changed by this account"


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write everything")
def test_a_read_only_file_in_a_folder_this_account_can_write_is_still_said(tmp_path):
    """A folder you can write lets you replace the file in it."""
    f = tmp_path / "hook.py"
    f.write_text("")
    os.chmod(f, 0o444)
    why = hook_access.this_account_can_write(str(f))
    assert why == f"{os.path.realpath(tmp_path)} can be changed by this account (it leads to {f})"


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write everything")
def test_a_file_only_an_administrator_can_write_is_not_said():
    """A system file, with every folder above it closed to this account's writes."""
    target = "/usr/bin/env" if os.path.exists("/usr/bin/env") else "/bin/sh"
    assert hook_access.this_account_can_write(target) is None


@posix_only
def test_managed_files_check_says_when_this_account_can_write_the_hook(tmp_path):
    py, script = tmp_path / "python", tmp_path / "guard_hook.py"
    py.write_text("")
    script.write_text("")
    command = guard.build_command("claude", str(py), str(script), "organisation") \
        if hasattr(guard, "build_command") else None
    if command is None or guard._HOOK_CMD.match(command) is None:
        pytest.skip("this build spells the hook command another way")
    lines = org_check.writable_lines(command)
    assert len(lines) == 1 and lines[0].startswith("  ! this account can change the hook this file names: ")
    assert lines[0].endswith("Install mcpgawk where only an administrator can write, then print the "
                             "file from that install.")


def test_a_command_that_is_not_ours_says_nothing():
    assert org_check.writable_lines("echo hello") == []


# ── review 25 Dec 2026, L6: the path AS NAMED, not only where it leads ──────────────────────────
@posix_only
def test_a_link_this_account_can_repoint_is_not_called_unchangeable(tmp_path, monkeypatch):
    """The managed file names a path. If that path is a link in a folder this account writes, the
    account can point it at another file, whatever the file it leads to today."""
    import os

    from mcpgawk import hook_access
    target_dir = tmp_path / "root-owned"
    target_dir.mkdir()
    target = target_dir / "python"
    target.write_text("x")
    link_dir = tmp_path / "mine"
    link_dir.mkdir()
    link = link_dir / "python"
    os.symlink(target, link)
    real_access = os.access
    # everything under "root-owned", and every folder above tmp_path, is not ours to write
    mine = os.path.realpath(link_dir)

    def access(p, mode, *a, **k):
        if mode == os.W_OK:
            return os.path.realpath(p) == mine or os.path.abspath(p) == str(link_dir)
        return real_access(p, mode, *a, **k)
    monkeypatch.setattr(os, "access", access)
    assert hook_access.this_account_can_write(str(target)) is None, "control: the target alone is safe"
    said = hook_access.this_account_can_write(str(link))
    assert said is not None and str(link_dir) in said


@posix_only
def test_a_folder_on_the_way_that_is_itself_a_link_is_followed_both_ways(tmp_path, monkeypatch):
    import os

    from mcpgawk import hook_access
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    (real_dir / "hook.py").write_text("x")
    holder = tmp_path / "holder"
    holder.mkdir()
    os.symlink(real_dir, holder / "via")
    named = holder / "via" / "hook.py"
    real_access = os.access
    writable = {os.path.abspath(holder)}

    def access(p, mode, *a, **k):
        if mode == os.W_OK:
            return os.path.abspath(p) in writable
        return real_access(p, mode, *a, **k)
    monkeypatch.setattr(os, "access", access)
    said = hook_access.this_account_can_write(str(named))
    assert said is not None and str(holder) in said, "the folder holding the link can be changed"



@posix_only
def test_a_chain_of_links_is_followed_one_link_at_a_time(tmp_path, monkeypatch):
    """named -> middle -> file. Only the folder holding the MIDDLE link is this account's to write:
    resolving the path in one jump never looks there."""
    import os

    from mcpgawk import hook_access
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    for d in (a, b, c):
        d.mkdir()
    (c / "python").write_text("x")
    os.symlink(c / "python", b / "python")
    os.symlink("../b/python", a / "python")              # a relative link, as installers write them
    real_access = os.access

    def access(p, mode, *args, **kw):
        if mode == os.W_OK:
            return os.path.abspath(p) == str(b)
        return real_access(p, mode, *args, **kw)
    monkeypatch.setattr(os, "access", access)
    said = hook_access.this_account_can_write(str(a / "python"))
    assert said is not None and str(b) in said
    assert hook_access.this_account_can_write(str(c / "python")) is None


@posix_only
def test_links_that_lead_back_to_themselves_are_said_as_cannot_be_checked(tmp_path, monkeypatch):
    import os

    from mcpgawk import hook_access
    os.symlink(tmp_path / "two", tmp_path / "one")
    os.symlink(tmp_path / "one", tmp_path / "two")
    monkeypatch.setattr(os, "access", lambda *a, **k: False)
    assert "cannot be checked" in hook_access.this_account_can_write(str(tmp_path / "one"))
