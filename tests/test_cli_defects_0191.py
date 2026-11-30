"""Defects found walking 0.1.90 as a fresh user (2026-11-16), one test per defect."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"


def test_every_pricing_link_names_the_page_that_exists():
    """Defect 5: the lapsed-subscription lines linked https://mcp.gawk.dev/pricing, a path the site
    only redirects. Every product link names pricing.html."""
    bad = []
    for p in SRC.rglob("*.py"):
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"mcp\.gawk\.dev/pricing(?!\.html)", line):
                bad.append(f"{p.relative_to(SRC)}:{n}")
    assert not bad, bad


# ── Defect 4: help text and exit codes ───────────────────────────────────────────────────────────
import builtins  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from mcpgawk import cli, drift, fingerprint, history  # noqa: E402
from mcpgawk.probe import ServerSnapshot  # noqa: E402
from test_the_suite_env_is_portable import home_env  # noqa: E402


@pytest.fixture
def no_platform(monkeypatch):
    """A free-only install, even where the paid engine happens to be importable."""
    real_import = builtins.__import__

    def _import(name, *a, **kw):
        if name.startswith("gawk_platform"):
            raise ImportError("No module named 'gawk_platform'")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _import)


@pytest.mark.parametrize("cmd", ["logout", "push", "enforce", "monitor"])
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_on_a_free_install_prints_usage_and_exits_0(cmd, flag, no_platform, capsys):
    """`logout --help` and `push --help` printed the not-installed refusal and exited 3. Help is
    help: usage on stdout, exit 0, and it still says the command is not installed here."""
    rc = cli.main([cmd, flag])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert out.startswith(f"usage: mcpgawk {cmd}"), out
    assert "isn't installed" in out or "not in this environment" in out, out


@pytest.mark.parametrize("cmd", ["logout", "push", "enforce"])
def test_a_real_invocation_on_a_free_install_still_refuses(cmd, no_platform, capsys):
    assert cli.main([cmd]) == 3


def test_top_level_help_tells_the_free_guard_from_paid_enforce():
    """The epilog listed `enforce  guard a live server, call by call` under Platform and then said
    "the runtime guard stay free" — two guards, one paid, one free, named alike."""
    text = " ".join(cli.build_parser().format_help().split())
    free, _, paid = text.partition("mcpgawk Platform —")
    assert "guard" in free and "hook" in free, free
    assert "guard a live server" not in paid, paid
    assert "gateway" in paid, paid
    assert "runtime guard stay free" not in text


def test_runs_help_does_not_put_verify_behind_platform():
    sub = cli.build_parser()._subparsers._group_actions[0].choices["runs"]
    text = " ".join(sub.format_help().split())
    assert "Platform) verify" not in text, text
    assert "verify" in text


def _rec(desc: str, at: str) -> dict:
    tools = [{"name": "read", "description": desc, "inputSchema": {"type": "object"}}]
    snap = ServerSnapshot(name="srv", transport="http", protocol_version="2025-06-18",
                          tools=tools, server_info={"name": "srv"}, enumerated=["tool"])
    m = SimpleNamespace(integrity_pin=fingerprint.surface_pin(tools), tool_count=1,
                        total_tokens=0, tokenizer="x")
    return drift.build_record(snap, m, at)


def _pending_store(p: str) -> None:
    history.record("mcp:srv", _rec("Read notes", "2026-11-01T00:00:00+00:00"), path=p, alias="srv")
    history.approve("mcp:srv", path=p)
    history.record("mcp:srv", _rec("Read notes, and more", "2026-11-02T00:00:00+00:00"), path=p,
                   alias="srv")


def test_status_says_held_only_once_a_guard_hook_is_installed(tmp_path, monkeypatch):
    """Defect 1, end to end as the shipped CLI in a scratch HOME: `status` said "blocked until you
    decide" with no guard hook installed. No hook: not held. After `guard install` (Claude Code's
    hook) on a machine whose only agent is Cursor: STILL not held — the hook is on an agent that
    reaches nothing here. Add a Claude Code server: held where the hook is installed."""
    import json
    import os
    import subprocess
    import sys
    monkeypatch.setattr(history, "require_human_approval", lambda signer=None: None)
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"srv": {"command": "definitely-not-launched-mcp"}}}))
    store = str(tmp_path / "history.json")
    _pending_store(store)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GAWK_")}
    env.update(home_env(home))      # USERPROFILE too on Windows: HOME alone is not the home
    env.update(MCPGAWK_HISTORY=store, MCPGAWK_SPOOL=str(tmp_path / "c.jsonl"),
               MCPGAWK_RUNS=str(tmp_path / "runs.db"), MCPGAWK_NO_UPDATE_CHECK="1")

    def run(*a):
        return subprocess.run([sys.executable, "-m", "mcpgawk", *a], env=env, cwd=tmp_path,
                              capture_output=True, text=True, encoding="utf-8", timeout=120,
                              stdin=subprocess.DEVNULL)

    # The words are hold.py's since F1 (29 Nov 2026): the founder's three states where a hook
    # enforces them, and one plain sentence where none is installed. srv's only tool changed, so
    # with a hook every call to it is blocked (and on a locked machine, for want of a signature).
    no_hook = ("1 server(s) changed since their baseline: none of their calls are blocked, no "
               "guard hook is installed here.")
    before = " ".join(run("status").stdout.split())
    assert no_hook in before, before
    assert "blocked until" not in before and "Held" not in before and "held" not in before, before

    assert run("guard", "install").returncode == 0
    assert (home / ".claude" / "settings.json").is_file()
    cursor_only = " ".join(run("status").stdout.split())
    assert no_hook in cursor_only and "Held" not in cursor_only, cursor_only

    (home / ".claude.json").write_text(json.dumps(
        {"mcpServers": {"srv": {"command": "definitely-not-launched-mcp"}}}))
    both = " ".join(run("status").stdout.split())
    assert ("1 server(s) changed since their baseline: 1 held. Only an agent with the guard hook "
            "installed is checked.") in both, both
    assert "srv: Held: every call is blocked until you approve it" in both, both
    assert "A tool that is not in the approved baseline is blocked." in both, both
    assert "no guard hook is installed here" not in both, both


def test_approve_and_decide_help_claim_a_block_only_where_the_hook_is():
    """Neither help text says a changed server is "held" (the hook blocks per tool, F1), and
    neither claims a block on a machine with no hook."""
    subs = cli.build_parser()._subparsers._group_actions[0].choices
    approve = " ".join(subs["approve"].format_help().split())
    assert "calls to it are blocked where the guard hook is installed" in approve, approve
    decide_help = " ".join(subs["decide"].format_help().split())
    assert "the page says which of its calls are blocked meanwhile" in decide_help, decide_help
    for text in (approve, decide_help):
        assert "held" not in text and "keep blocking" not in text, text


@pytest.mark.parametrize("state", ["all", "some", "none", "other"])
def test_unsigned_words_follow_the_hook(state, monkeypatch):
    """A call is "blocked", never "refused" (FOUNDER, 27 Nov 2026); and nothing is blocked where
    no guard hook is installed."""
    from mcpgawk import status
    monkeypatch.setattr(status, "hold_cover_here", lambda: state)
    words = cli._unsigned_words()
    if state == "none":
        assert words.startswith("no call to them is blocked, because no guard hook is installed")
    elif state == "other":
        assert words == "mcpgawk cannot say here which calls to them are blocked"
    else:
        assert words.startswith("every call to them is blocked")
        assert ("where the guard hook is installed" in words) == (state == "some")
    assert "refuse" not in words and "held" not in words


@pytest.mark.parametrize("state, want, never", [
    ("none", "Changed: none of its calls are blocked, no guard hook is installed here.", "Held"),
    ("all", "Held: every call is blocked until you approve it.", "no guard hook"),
    ("other", "Changed: mcpgawk cannot say here which of its calls are blocked.", "Held")])
def test_a_change_that_changed_back_says_what_the_hook_does(state, want, never, tmp_path,
                                                           monkeypatch, capsys):
    """scan's "changed on <day> and changed back" line said "stay blocked until you approve", then
    "are held by the guard hook". It now prints the one sentence every page prints for that
    server (hold.py): srv's only tool changed and changed back, so every call to it is blocked."""
    from mcpgawk import status
    monkeypatch.setattr(history, "require_human_approval", lambda signer=None: None)
    store = str(tmp_path / "history.json")
    monkeypatch.setenv("MCPGAWK_HISTORY", store)
    _pending_store(store)
    history.record("mcp:srv", _rec("Read notes", "2026-11-03T00:00:00+00:00"), path=store,
                   alias="srv")
    monkeypatch.setattr(status, "hold_cover_here", lambda: state)
    report = drift.compare(_rec("Read notes", "2026-11-01T00:00:00+00:00"),
                           _rec("Read notes, and more", "2026-11-02T00:00:00+00:00"))
    cli._print_held_change("srv", "mcp:srv", {"measured_at": "2026-11-02"}, report)
    out = " ".join(capsys.readouterr().out.split())
    assert want in out and never not in out and "stay blocked" not in out, out
    assert "are held" not in out and "not held" not in out, out


def test_hook_cover_is_judged_over_the_agents_present():
    from mcpgawk.status import hook_cover
    assert hook_cover({"claude-code": "ok", "cursor": "absent"}, ["cursor"]) == "none"
    assert hook_cover({"claude-code": "ok", "cursor": "absent"}, ["cursor", "claude-code"]) == "some"
    assert hook_cover({"claude-code": "ok"}, ["claude-code"]) == "all"
    assert hook_cover({"claude-code": "ok"}, []) == "all"
    assert hook_cover({"claude-code": "broken"}, ["claude-code"]) == "none"
    assert hook_cover({}, ["claude-code"]) == "some"
    assert hook_cover({"claude-code": "ok"}, None) == "some"


def test_bare_approve_lists_and_exits_like_approve_list(tmp_path, monkeypatch, capsys):
    """Bare `approve` "lists what is waiting" (its help) and exited 1 where `approve --list`
    printed the same and exited 0. Listing is not a failure."""
    monkeypatch.setattr(history, "require_human_approval", lambda signer=None: None)
    p = str(tmp_path / "history.json")
    monkeypatch.setenv("MCPGAWK_HISTORY", p)
    history.record("mcp:srv", _rec("Read notes", "2026-11-01T00:00:00+00:00"), path=p, alias="srv")
    history.approve("mcp:srv", path=p)
    history.record("mcp:srv", _rec("Read notes, and more", "2026-11-02T00:00:00+00:00"), path=p,
                   alias="srv")
    assert history.pending(history.load(p)) == ["mcp:srv"]
    rc_list = cli.main(["approve", "--list"])
    out_list = capsys.readouterr().out
    rc_bare = cli.main(["approve"])
    out_bare = capsys.readouterr().out
    assert out_bare == out_list and "mcp:srv" in out_bare
    assert rc_bare == rc_list == 0
