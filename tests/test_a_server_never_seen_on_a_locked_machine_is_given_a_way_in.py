"""A locked machine blocks a server mcpgawk has no record of (30 Dec 2026).

The person was told "Review it, then approve it in your own terminal". For a server built into the
agent that cannot work: no config file declares it, so no scan finds it and `mcpgawk approve NAME`
has nothing to approve. The one way in is `--name-only`, which nothing on screen named. The
person's line now names both ways in and what name-only leaves unchecked.

The AGENT's text is unchanged and names no approval command (decision.py's rule).
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import cli, guard_hook, history
from test_guard_locked_signatures import _both_texts, _denied, _lock, _signer
from test_guard_locked_signatures import anchor_dir, person, store  # noqa: F401  (fixtures)


def _call(store, server, fmt="claude"):  # noqa: F811
    event = {"tool_name": f"mcp__{server}__list", "tool_input": {}}
    out, _note = guard_hook.decide(event, Path(store))
    return out


def _commands(text: str) -> list[str]:
    return re.findall(r"`([^`]+)`", text)


@pytest.mark.parametrize("server", ["memory", "claude_ai_Linear"])
def test_the_person_is_told_both_ways_in_and_the_catch(store, anchor_dir, person, server):  # noqa: F811
    _lock(store)
    out = _call(store, server)
    assert _denied(out)
    _reason, said = _both_texts(out)
    assert _commands(said) == ["mcpgawk scan", f"mcpgawk approve {server}",
                               f"mcpgawk approve --name-only {server}"], said
    assert "checks none of its calls for drift" in said, said


@pytest.mark.parametrize("server", ["memory", "claude_ai_Linear"])
def test_the_agents_text_is_unchanged_and_names_no_command(store, anchor_dir, person, server):  # noqa: F811
    _lock(store)
    reason, _said = _both_texts(_call(store, server))
    old = guard_hook.stopped(guard_hook.LOCKED_REFUSAL.format(server=server),
                             guard_hook.LOCKED_HUMAN.format(server=server, tool="list"))
    assert reason == guard_hook._agent_text(old)
    assert "name-only" not in reason and "`" not in reason and "mcpgawk approve" not in reason


def test_a_server_on_record_keeps_todays_line(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    _reason, said = _both_texts(_call(store, "srv"))
    assert said == guard_hook.LOCKED_HUMAN.format(server="srv", tool="list")


def test_an_account_with_no_key_is_still_given_no_command(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    Path(al.key_path(store)).unlink()
    _reason, said = _both_texts(_call(store, "memory"))
    assert said == guard_hook.LOCKED_HUMAN_NO_KEY.format(server="memory", tool="list")


@pytest.mark.parametrize("server", ["memory", "-odd", "two words"])
def test_the_name_only_command_it_gives_is_accepted_and_opens_the_call(
        store, anchor_dir, person, monkeypatch, capsys, server):  # noqa: F811
    """The command as printed, through the real parser, then the same call again."""
    _lock(store)
    _reason, said = _both_texts(_call(store, server))
    argv = shlex.split(_commands(said)[-1])
    assert argv[0] == "mcpgawk"
    monkeypatch.setattr(history, "default_path", lambda: store)
    monkeypatch.setattr(cli, "_approval_signer", lambda _path: (_signer(store), None))
    assert cli.main(argv[1:]) == 0, capsys.readouterr()
    assert server in json.loads(Path(store).read_text())["name_only"]
    assert not _denied(_call(store, server))


def test_cursor_shows_the_person_the_way_in_and_the_agent_none(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    out = guard_hook._deny("cursor", "r", "h", person=guard_hook.LOCKED_UNSEEN_PERSON.format(
        server="memory", tool="list", arg="memory"))
    assert "--name-only" in out["user_message"] and "--name-only" not in out["agent_message"]
