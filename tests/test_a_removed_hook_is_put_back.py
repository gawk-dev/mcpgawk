"""A guard hook that disappears is put back, unless the person removed it (FOUNDER 2026-11-20 "yes go
ahead", after the Runlayer and hooks-vendor read: the hook lives in config the agent can edit, and
nothing here noticed a removed one or put it back).

THE NON-NEGOTIABLES (written before the code; the ContextKey rule):
  1. Only an agent a PERSON protected is ever watched. A hook is never installed where one was not
     chosen: "never protected" stays untouched.
  2. A hook the person removed on purpose stays removed.
  3. The hook that is put back is the EXACT command that was recorded. If this install cannot write
     that exact command (another mcpgawk, a vanished interpreter), it reports and writes nothing.
  4. An agent whose config folder is gone is left alone: no folder is ever recreated.
  5. Nothing is written when the hook is fine (a backup per tick fills a disk).
  6. It gives up and says so after repeated put-backs: it never fights another tool for ever.
  7. "Removed, not by you" is its own state, never the same as "never protected".

LIMIT, stated: the record is a file in the user's home. On a machine without the approval lock an
agent that can edit the hook config can edit the record too; this catches accidents, other tools
and casual removal, not a determined local agent.
"""
from __future__ import annotations

import dataclasses
import json
import sys

import pytest

from mcpgawk import agents, guard, hook_watch


@pytest.fixture
def cursor(tmp_path, monkeypatch):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    home = tmp_path / "home" / ".cursor"
    home.mkdir(parents=True)
    return dataclasses.replace(agents.ADAPTERS["cursor"], config=home / "hooks.json")


def _protect(adapter) -> list[str]:
    guard.install_for(adapter, python=sys.executable)
    hook_watch.record_protected(adapter)
    return guard.configured_commands(adapter)


def test_a_protected_agent_whose_hook_is_removed_reads_missing_and_is_put_back(cursor):
    cmds = _protect(cursor)
    assert hook_watch.state_for(cursor) == "ok"
    guard.uninstall_for(cursor)                       # an agent or another tool edits the config
    assert hook_watch.state_for(cursor) == "missing"
    out = hook_watch.repair(cursor)
    assert out.changed and "put back" in out.message, out
    assert guard.configured_commands(cursor) == cmds, "the hook put back is not the one recorded"
    assert hook_watch.state_for(cursor) == "ok"


def test_an_agent_nobody_protected_is_never_touched(cursor):
    assert hook_watch.state_for(cursor) == "never"
    out = hook_watch.repair(cursor)
    assert not out.changed and not cursor.config.exists()


def test_a_hook_the_person_removed_stays_removed(cursor):
    _protect(cursor)
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor)
    assert hook_watch.state_for(cursor) == "removed-on-purpose"
    assert not hook_watch.repair(cursor).changed
    assert guard.configured_commands(cursor) == []


def test_nothing_is_written_while_the_hook_is_fine(cursor):
    _protect(cursor)
    before = (cursor.config.stat().st_mtime_ns, sorted(p.name for p in cursor.config.parent.iterdir()))
    out = hook_watch.repair(cursor)
    assert not out.changed
    assert (cursor.config.stat().st_mtime_ns, sorted(p.name for p in cursor.config.parent.iterdir())) == before


def test_a_vanished_agent_folder_is_not_recreated(cursor):
    _protect(cursor)
    cursor.config.unlink()
    for p in list(cursor.config.parent.iterdir()):
        p.unlink()
    cursor.config.parent.rmdir()
    out = hook_watch.repair(cursor)
    assert not out.changed and not cursor.config.parent.exists()
    assert "no longer on this machine" in out.message


def test_a_command_this_install_cannot_write_exactly_is_reported_not_guessed(cursor, tmp_path):
    _protect(cursor)
    store = json.loads(open(hook_watch.store_path()).read())
    other = f'"{tmp_path}/other-venv/bin/python" "{tmp_path}/other/guard_hook.py" --format cursor  # {guard.MARKER}'
    store["agents"]["cursor"]["commands"] = [other]
    open(hook_watch.store_path(), "w").write(json.dumps(store))
    guard.uninstall_for(cursor)
    out = hook_watch.repair(cursor)
    assert not out.changed and guard.configured_commands(cursor) == []
    assert "Run `mcpgawk`" in out.message


def test_it_gives_up_after_repeated_put_backs_and_says_so(cursor):
    _protect(cursor)
    for _ in range(hook_watch.MAX_REPAIRS):
        guard.uninstall_for(cursor)
        assert hook_watch.repair(cursor).changed
    guard.uninstall_for(cursor)
    out = hook_watch.repair(cursor)
    assert not out.changed and "stopped putting it back" in out.message
    assert hook_watch.state_for(cursor) == "missing"


def test_a_broken_hook_counts_as_missing(cursor, monkeypatch):
    _protect(cursor)
    monkeypatch.setattr(guard, "hook_health_for", lambda a: "broken")
    assert hook_watch.state_for(cursor) == "missing"


def test_seeding_records_only_a_hook_that_works_now(cursor):
    guard.install_for(cursor, python=sys.executable)        # installed before this feature existed
    assert hook_watch.state_for(cursor) == "never"
    hook_watch.seed([cursor])
    assert hook_watch.state_for(cursor) == "ok"
    guard.uninstall_for(cursor)
    assert hook_watch.state_for(cursor) == "missing"


def test_seeding_never_marks_an_absent_hook_or_overrides_a_removal(cursor):
    hook_watch.seed([cursor])
    assert hook_watch.state_for(cursor) == "never"
    _protect(cursor)
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor)
    guard.install_for(cursor, python=sys.executable)        # someone else's install, not recorded
    hook_watch.seed([cursor])
    assert json.loads(open(hook_watch.store_path()).read())["agents"]["cursor"]["state"] == "removed"


def test_the_guard_hook_never_loads_the_repair():
    import pathlib
    src = pathlib.Path(guard.__file__).with_name("guard_hook.py").read_text(encoding="utf-8")
    assert "hook_watch" not in src, "the per-call hook must never be able to rewrite an agent's config"


def test_a_working_hook_from_another_install_is_not_repointed_at_this_one(cursor, tmp_path):
    """The recorded command still runs (its interpreter and script exist) but it belongs to ANOTHER
    mcpgawk install. Putting "a" hook back from here would silently move the person's hook to this
    copy; the exact command or nothing."""
    _protect(cursor)
    other_script = tmp_path / "other-install" / "guard_hook.py"
    other_script.parent.mkdir()
    other_script.write_text("# another install's hook\n")
    other = f'"{sys.executable}" "{other_script}" --format cursor  # {guard.MARKER}'
    assert guard._still_runs(other), "the fixture command must be one that still runs"
    store = json.loads(open(hook_watch.store_path()).read())
    store["agents"]["cursor"]["commands"] = [other]
    open(hook_watch.store_path(), "w").write(json.dumps(store))
    guard.uninstall_for(cursor)
    out = hook_watch.repair(cursor)
    assert not out.changed and guard.configured_commands(cursor) == [], guard.configured_commands(cursor)


def test_the_record_follows_a_moved_history_store(tmp_path, monkeypatch):
    """GATE THE WRITE, NOT THE CALLER (runlog.default_path, 2026-09-02). Found 2026-11-20: a test
    that redirected only MCPGAWK_HISTORY drove `status`, and the seed wrote the founder's REAL
    ~/.mcpgawk/protected-agents.json; the real-home check caught it. A store that has been moved
    takes this record with it."""
    monkeypatch.delenv(hook_watch.STORE_ENV, raising=False)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "elsewhere" / "history.json"))
    assert hook_watch.store_path() == tmp_path / "elsewhere" / "protected-agents.json"
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "explicit.json"))
    assert hook_watch.store_path() == tmp_path / "explicit.json"
