"""On a locked machine, "I removed this hook on purpose" must be signed with the approval passphrase
(FOUNDER 2026-11-20 "2 yes").

The record that stops a put-back is a file in the user's home, so the agent that removed a hook could
also write "removed on purpose". On a machine with the approval lock that record now counts only when
it carries a signature the root-owned anchor verifies; anything else is treated as not on purpose,
and the hook is put back. On a machine without the lock nothing changes, and that limit is said.
"""
from __future__ import annotations

import dataclasses
import json
import os
import sys

import pytest

from mcpgawk import agents, guard, history, hook_watch
from mcpgawk import approval_lock as al
from test_the_suite_env_is_portable import play_root

PASS = "correct horse battery staple"


@pytest.fixture
def cursor(tmp_path, monkeypatch):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "home" / ".mcpgawk" / "history.json"))
    (tmp_path / "home" / ".mcpgawk").mkdir(parents=True)
    cfg = tmp_path / "home" / ".cursor" / "hooks.json"
    cfg.parent.mkdir(parents=True)
    a = dataclasses.replace(agents.ADAPTERS["cursor"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"cursor": a})
    guard.install_for(a, python=sys.executable)
    hook_watch.record_protected(a)
    return a


@pytest.fixture
def locked(tmp_path, monkeypatch):
    d = tmp_path / "root-owned" / "mcpgawk"
    d.mkdir(parents=True)
    os.chmod(d, 0o755)
    os.chmod(d.parent, 0o755)
    monkeypatch.setattr(al, "ANCHOR_DIRS", {al._platform(): d})
    play_root(monkeypatch)
    doc, pub = al.create_key(PASS)
    al.write_key(doc, al.key_path(os.environ["MCPGAWK_HISTORY"]))
    al.write_anchor_unprivileged_for_tests(pub)
    assert al.locked()
    # Locking changes the mode the hook was written for (W1 class C): the personal-mode knob is now
    # stale and reads as broken until the person re-runs the install, as they would after locking.
    for a in agents.ADAPTERS.values():
        if guard.is_installed_for(a):
            assert guard.hook_health_for(a) == "broken"
            guard.install_for(a, python=sys.executable)
            hook_watch.record_protected(a)
            assert guard.hook_health_for(a) == "ok"
    return al.unlock(PASS, os.environ["MCPGAWK_HISTORY"])


def test_an_unsigned_removal_on_a_locked_machine_does_not_stop_the_put_back(cursor, locked):
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor)                       # what an agent editing the file can do
    assert hook_watch.state_for(cursor) == "missing"
    assert hook_watch.repair(cursor).changed
    assert guard.hook_health_for(cursor) == "ok"


def test_a_signed_removal_on_a_locked_machine_stays_removed(cursor, locked):
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor, signer=locked)
    assert hook_watch.state_for(cursor) == "removed-on-purpose"
    assert not hook_watch.repair(cursor).changed


def test_a_signature_for_one_agent_does_not_cover_another_or_a_later_edit(cursor, locked):
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor, signer=locked)
    doc = json.loads(open(hook_watch.store_path()).read())
    doc["agents"]["cursor"]["at"] = "2030-01-01T00:00:00Z"   # the signed fact was edited
    open(hook_watch.store_path(), "w").write(json.dumps(doc))
    assert hook_watch.state_for(cursor) == "missing"
    doc["agents"]["other"] = dict(doc["agents"]["cursor"])
    other = dataclasses.replace(cursor, key="other")
    open(hook_watch.store_path(), "w").write(json.dumps(doc))
    assert hook_watch.state_for(other) != "removed-on-purpose"


def test_without_the_lock_an_unsigned_removal_still_counts(cursor):
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor)
    assert hook_watch.state_for(cursor) == "removed-on-purpose"


def test_guard_uninstall_asks_for_the_passphrase_and_signs(cursor, locked, monkeypatch):
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: PASS)
    assert guard.main(["uninstall"]) == 0
    assert hook_watch.state_for(cursor) == "removed-on-purpose"
    assert guard.configured_commands(cursor) == []


def test_a_wrong_passphrase_removes_nothing(cursor, locked, monkeypatch, capsys):
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: "not the passphrase at all")
    assert guard.main(["uninstall"]) == 4
    assert guard.hook_health_for(cursor) == "ok" and hook_watch.state_for(cursor) == "ok"
    assert "Nothing was removed" in capsys.readouterr().err


def test_no_terminal_for_the_passphrase_removes_nothing(cursor, locked, monkeypatch):
    def _none(prompt):
        raise al.NoTerminal("no terminal")
    monkeypatch.setattr(al, "read_passphrase", _none)
    assert guard.main(["uninstall"]) == 4
    assert guard.hook_health_for(cursor) == "ok"


def test_the_agent_session_refusal_comes_before_any_passphrase(cursor, locked, monkeypatch):
    asked = []
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: asked.append(1) or PASS)
    monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    assert guard.main(["uninstall"]) == 4 and not asked


def test_an_intact_signed_removal_copied_to_another_agent_does_not_count(cursor, locked):
    guard.uninstall_for(cursor)
    hook_watch.record_removed(cursor, signer=locked)
    doc = json.loads(open(hook_watch.store_path()).read())
    doc["agents"]["other"] = dict(doc["agents"]["cursor"])      # untouched signature, wrong agent
    open(hook_watch.store_path(), "w").write(json.dumps(doc))
    other = dataclasses.replace(cursor, key="other")
    assert hook_watch.state_for(cursor) == "removed-on-purpose"
    assert hook_watch.state_for(other) != "removed-on-purpose"
