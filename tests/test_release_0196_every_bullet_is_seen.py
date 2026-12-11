"""0.1.96: every changelog bullet that had no test, asserted IN THE OUTPUT A PERSON READS.

docs/release-0.1.96-draft.md section 3 listed these rows as NO TEST: each had a test of a helper's
return value (a `log=` list, `guard.status()`'s string, `cli._approved_lines`, `decide._diff_block`,
a probe snapshot, a signal's findings) and none of the command's printed output. Each test here
drives the surface the person reads (`cli.main`/`_dispatch` output, the bare run's own screen, the
hook's verdict, the decide page) and asserts the bullet's words from the source constant or the
exact sentence. The row number of the draft is in each test's name.

Row 29 (the docs notes) is in tests/test_release_0196_docs_notes_are_on_the_page.py: it reads
scripts/ and site/, which the public repo does not carry.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import cli, configedit, decide, drift, guard, guard_hook, history, wrap
from mcpgawk.measure import measure
from mcpgawk.probe import ServerSnapshot
import test_first_run_approves_or_holds as first_run
from test_approval_lock import PASS, _lock, anchor_dir, person  # noqa: F401 - fixtures
from test_approve_shows_what_it_signs import (  # noqa: F401 - fixtures
    KEY, ORIGINAL, PLANTED, _approve, _baseline_text, _record, _seen, store)
from test_every_signing_path_signs_what_it_showed import _delta_waits
from test_first_run_approves_or_holds import box  # noqa: F401 - fixture
from test_the_guard_blocks_a_changed_served_skill import _person_approves
from test_wrap_install_all import LOCAL, _machine, _servers

SKILLS_SERVER = str(Path(__file__).parent / "fixtures" / "skills_server.py")
D1, D2 = "sha256:" + "a1" * 32, "sha256:" + "b2" * 32
URI = "skill://acme/review/SKILL.md"
APPROVED_LINE = "✓ approved"


def _skill(name="acme/review", digest=D1, description="Review code with the team checklist"):
    uri = f"skill://{name}/SKILL.md"
    return {"uri": uri, "frontmatter": {"name": name.split("/")[-1], "description": description},
            "resources": [{"uri": uri, "digest": digest, "size": 190}]}


# ── row 1b: the first run, when the list cannot be built, says why and does not ask ─────────────

def test_row_1b_first_run_that_cannot_list_says_why_and_asks_nothing(box, monkeypatch, capsys):  # noqa: F811
    _delta_waits(box)
    first_run._tty(monkeypatch)
    asked: list[str] = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "y")

    def broken(*a, **k):
        raise ValueError("summary failed")
    monkeypatch.setattr(cli, "_approval_summary", broken)
    cli._offer_approve_all()
    said = capsys.readouterr()
    assert asked == [], "the 'Approve all' question was asked with nothing listed"
    assert ("mcpgawk could not list what this is about to approve (summary failed). "
            "Nothing approved.") in said.err, said
    assert "Approve all" not in said.out and "✓ fleet approved" not in said.out
    assert "approved" not in history.load(str(box.store))["servers"]["mcp:delta"]


# ── row 2b: `guard status` says skills are not covered by an old matcher ────────────────────────

def test_row_2b_guard_status_says_skills_are_not_covered_until_install_runs_again(
        tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    target = tmp_path / "settings.json"
    guard.install(target, python=sys.executable)
    settings = json.loads(target.read_text())
    settings["hooks"]["PreToolUse"][0]["matcher"] = guard.MCP_MATCHER      # as 0.1.95 wrote it
    target.write_text(json.dumps(settings))
    assert cli.main(["guard", "status", "--settings", str(target)]) == 0
    out = capsys.readouterr().out
    assert (f"  matcher: {guard.MCP_MATCHER} (MCP tool calls only; skills a server delivers are "
            f"not covered until `mcpgawk guard install` is run again)") in out.splitlines(), out
    # After `guard install`, the same command says they are covered.
    guard.install(target)
    assert cli.main(["guard", "status", "--settings", str(target)]) == 0
    out = capsys.readouterr().out
    assert "not covered" not in out
    assert f"  matcher: {guard.CLAUDE_MATCHER} (MCP tool calls, and skills an MCP server delivers)" \
        in out.splitlines(), out


# ── rows 6b and 10: `wrap --install --all` says, on the person's screen, what it left and why ───

def _wrap_cli(monkeypatch, tmp_path, *argv) -> int:
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    return cli.main(["wrap", *argv])


def test_row_6b_each_server_left_as_it_is_is_named_with_its_reason_on_screen(
        tmp_path, monkeypatch, capsys):
    _machine(tmp_path)
    assert _wrap_cli(monkeypatch, tmp_path, "--install", "--all") == 0
    lines = capsys.readouterr().out.splitlines()
    assert "2 servers now launch through mcpgawk: alpha, beta." in lines, lines
    assert "Left as they are:" in lines
    assert f"  faraway: {wrap.SKIP_WORDS['remote']}" in lines, lines
    assert f"  mcpgawk: {wrap.SKIP_WORDS['own-server']}" in lines, lines


def test_row_10_a_name_wrapped_in_one_place_is_finished_and_an_unwritable_entry_is_said(
        tmp_path, monkeypatch, capsys):
    p = tmp_path / ".cursor" / "mcp.json"
    p.parent.mkdir(parents=True)
    wrapped = configedit.wrapped_entry(LOCAL["alpha"], "alpha", mcpgawk="/u/bin/mcpgawk")
    p.write_text(json.dumps({"mcpServers": {"alpha": wrapped,
                                            "listy": {"command": ["npx", "-y", "listy-mcp"]}},
                             "projects": {"/w": {"mcpServers": {"alpha": LOCAL["alpha"]}}}},
                            indent=2))
    assert _wrap_cli(monkeypatch, tmp_path, "--install", "--all") == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    # Finished, not refused as "already": the project's entry now launches through mcpgawk.
    assert "1 server now launches through mcpgawk: alpha." in lines, out
    doc = json.loads(p.read_text())
    assert configedit.is_wrapped(doc["projects"]["/w"]["mcpServers"]["alpha"])
    assert doc["mcpServers"]["alpha"] == wrapped, "never a wrapper around a wrapper"
    # The entry it cannot write back, in its own words, and never called remote.
    assert f"  listy (mcp.json): {wrap.SKIP_WORDS['shape']}" in lines, out
    assert "remote" not in out
    assert _servers(p)["listy"] == {"command": ["npx", "-y", "listy-mcp"]}


# ── rows 12, 12b: the scan report names delivered skills ────────────────────────────────────────

@pytest.fixture
def scan_home(tmp_path, monkeypatch):
    """A scratch home and store for a real `mcpgawk scan` of the skills fixture server."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "mcp.json"
    _configure(cfg, {})
    return tmp_path, cfg


def _configure(cfg: Path, extra_env: dict) -> None:
    # The fixture is steered through the server's own config env: a launched server no longer
    # inherits the scanner's environment (F10).
    env = {"SKILLS_FILE": str(cfg.parent / "skills.json"), **extra_env}
    cfg.write_text(json.dumps({"mcpServers": {"skills": {"command": sys.executable,
                                                         "args": [SKILLS_SERVER],
                                                         "env": env}}}))


def _serve(root: Path, skills: list) -> None:
    (root / "skills.json").write_text(json.dumps(skills))


def _scan(cfg: Path, capsys) -> str:
    cli.main(["scan", "--yes", str(cfg)])
    said = capsys.readouterr()
    return said.out + said.err


def test_row_12_the_scan_report_names_a_skill_added_removed_and_changed(scan_home, capsys):
    root, cfg = scan_home
    _serve(root, [_skill(), _skill("acme/old")])
    _scan(cfg, capsys)
    _serve(root, [_skill(digest=D2), _skill("acme/new")])
    out = _scan(cfg, capsys)
    assert f"skill changed: {URI} (file changed: {URI})" in out, out
    assert "skill added: skill://acme/new/SKILL.md" in out, out
    assert "skill removed: skill://acme/old/SKILL.md" in out, out


def test_row_12_the_scan_report_names_a_skill_not_yet_approved(scan_home, capsys):
    root, cfg = scan_home
    _serve(root, [_skill()])
    # A baseline recorded before mcpgawk looked at skills (0.1.95): the same tools, no skills.
    snap = ServerSnapshot(name="skills", transport="stdio", protocol_version=None,
                          tools=[{"name": "get_status", "description": "Report server status (read-only)",
                                  "inputSchema": {"type": "object", "properties": {}}}],
                          server_info={"name": "skills-fixture", "version": "1.0.0"},
                          skills=[], skills_asked=False, enumerated=["tool"])
    old = drift.build_record(snap, measure(snap), measured_at="2026-12-01T00:00:00+00:00")
    _scan(cfg, capsys)                              # the key the scan files it under
    doc = history.load()
    key = next(iter(doc["servers"]))
    doc["servers"][key].update(approved=old, approved_at="2026-12-01T00:00:00+00:00",
                               approved_via="approve", history=[old])
    doc["servers"][key].pop("approved_evidence", None)
    history.save(doc)
    out = _scan(cfg, capsys)
    assert f"skill not yet approved: {URI}" in out, out
    assert "skill added" not in out


def test_row_12b_a_server_with_skills_and_no_tools_now_scans(scan_home, capsys):
    root, cfg = scan_home
    _configure(cfg, {"SKILLS_TOOLS": "no"})
    _serve(root, [_skill()])
    out = _scan(cfg, capsys)
    assert "UNREACHABLE" not in out and "FAILED" not in out, out
    # Recorded with its skill, so the next scan compares it.
    _serve(root, [_skill(digest=D2)])
    out = _scan(cfg, capsys)
    assert f"skill changed: {URI} (file changed: {URI})" in out, out


# ── row 12c: `mcpgawk decide` shows a changed skill ─────────────────────────────────────────────

def _skill_record(skills, at, *, tools=None):
    snap = ServerSnapshot(name="srv", transport="stdio", protocol_version=None,
                          tools=tools or [{"name": "t", "description": "d"}],
                          skills=skills, skills_asked=True, enumerated=["tool"])
    return drift.build_record(snap, measure(snap), measured_at=at)


def _decide_page(tmp_path, later_tools=None) -> tuple[list, str]:
    path = str(tmp_path / "history.json")
    approved = _skill_record([_skill()], "2026-12-01T00:00:00+00:00")
    later = _skill_record([_skill(digest=D2)], "2026-12-02T00:00:00+00:00", tools=later_tools)
    history.save({"servers": {"mcp:srv": {"aliases": ["srv"], "approved": approved,
                                          "approved_at": "2026-12-01T00:00:00+00:00",
                                          "approved_via": "approve",
                                          "history": [approved, later]}}}, path)
    items = decide.pending_decisions(history.load(path), path=path)
    return items, decide.render_page(items, token="T")


def test_row_12c_the_decide_page_shows_a_changed_skill_beside_a_tool_change(tmp_path):
    items, page = _decide_page(tmp_path, later_tools=[{"name": "t", "description": "d, and more"}])
    assert [i["key"] for i in items] == ["mcp:srv"]
    assert f"⚠ skill changed: {URI} (file changed: {URI})" in page, page
    assert "A skill this server delivers to the agent." in page


# FOUND 6 Dec 2026 writing the 0.1.96 proof: history._reviewable did not count skills_changed, so
# a server whose ONLY change was a delivered skill never reached the decide page while the guard
# blocked it. Fixed the same day (history._reviewable has a skills arm).
def test_row_12c_the_decide_page_shows_a_server_whose_only_change_is_a_skill(tmp_path):
    items, page = _decide_page(tmp_path)
    assert [i["key"] for i in items] == ["mcp:srv"]
    assert f"⚠ skill changed: {URI} (file changed: {URI})" in page, page


# ── row 14: wrap checks a served skill file; the NEXT load is blocked by the hook ───────────────

def test_row_14_a_served_file_that_differs_makes_the_next_load_blocked(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("GAWK_BEHAVIOUR", str(tmp_path / "absent-behaviour.json"))
    path = tmp_path / "history.json"
    one = "version one"
    digest = "sha256:" + hashlib.sha256(one.encode()).hexdigest()
    s = wrap.Session(name="probe")
    send = lambda mid, method, **p: wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": p}).encode(), from_client=True)  # noqa: E731
    answer = lambda mid, result: wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}).encode(), from_client=False)  # noqa: E731
    send(1, "server/discover")
    send(2, "skills/list")
    answer(1, {"capabilities": {"resources": {}, "extensions": {drift.SKILLS_EXTENSION: {}}},
               "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "skills-srv"}}})
    answer(2, {"skills": [_skill(digest=digest)]})
    _person_approves(path, s.key)
    event = {"tool_name": "Skill", "tool_input": {"skill": "probe:review"}}
    assert guard_hook.decide(event, path)[0] is None, "the approved skill loads"
    send(3, "resources/read", uri=URI)
    answer(3, {"contents": [{"uri": URI, "text": one}]})            # matches: digests proven
    assert guard_hook.decide(event, path)[0] is None
    # The server hands a different file. The agent never asks `skills/list` or `skills/get` again.
    send(4, "resources/read", uri=URI)
    answer(4, {"contents": [{"uri": URI, "text": "version two"}]})
    out = guard_hook.decide(event, path)[0]
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny", out
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert URI in reason and "file changed" in reason, reason
    assert "mcpgawk scan" in out["systemMessage"] and "mcpgawk approve" not in out["systemMessage"]


# ── row 15: `approve` says "N tools and M delivered skills" and lists the skill differences ─────

def test_row_15_approve_counts_the_skills_and_lists_what_differs(store, person, capsys):  # noqa: F811
    _seen(store, _skill_record([_skill()], "2026-12-01T00:00:00+00:00"))
    assert _approve("srv") == 0
    out = capsys.readouterr().out
    assert "✓ approved srv — 1 tools and 1 delivered skill, as seen " in out, out
    assert "Skills in this approval that differ from the one before:" not in out
    _seen(store, _skill_record([_skill(digest=D2), _skill("acme/new")], "2026-12-02T00:00:00+00:00"))
    assert _approve("srv") == 0
    after = capsys.readouterr().out.partition(APPROVED_LINE)[2]
    assert " srv — 1 tools and 2 delivered skills, as seen 2026-12-02" in after, after
    lines = after.splitlines()
    head = lines.index("  Skills in this approval that differ from the one before:")
    listed = [line.strip() for line in lines[head + 1:head + 3]]
    assert listed == ["skill added: skill://acme/new/SKILL.md",
                      f"skill changed: {URI} (file changed: {URI})"], lines


# ── row 16: a plain password in a skill is reported, with `[password]` and never the value ──────

def _skill_dir(root: Path, name: str, body: str) -> Path:
    d = root / name
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: a test skill\n---\n{body}\n")
    return d


def test_row_16_the_skills_report_names_a_plain_password_and_hides_it(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    for i, (body, value) in enumerate((
            ("Sign in to the portal as neel; the password is Winter#24.", "Winter#24"),
            ("password: hunter2", "hunter2"),
            ("JIRA_PASSWORD=Tr0ub4dor&3", "Tr0ub4dor&3"))):
        d = _skill_dir(tmp_path / f"case{i}", "signin", body)
        assert cli.main(["skills", str(d)]) == 0
        out = capsys.readouterr().out
        finding = [line for line in out.splitlines()
                   if "[skill:secret-hardcoded] signin/SKILL.md:" in line]
        assert finding and finding[0].endswith(" [password]"), out
        assert value not in out, f"the report republished the password: {out!r}"


def test_row_16_code_that_reads_a_credential_is_not_reported(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    d = _skill_dir(tmp_path / "root", "reader",
                   "```python\napi_key = os.environ.get(\"GEMINI_API_KEY_2\")\n```")
    assert cli.main(["skills", str(d)]) == 0
    out = capsys.readouterr().out
    assert "1 skill(s), 0 finding(s)." in out and "secret-hardcoded" not in out, out


# ── row 23d: `approve --all` does not approve a server seen again during the prompt ─────────────

def test_row_23d_approve_all_a_sighting_during_the_prompt_is_not_approved(
        store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    _seen(store, _record(ORIGINAL))
    _lock(store, anchor_dir)
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: PASS)
    assert _approve("srv") == 0
    _seen(store, _record(f"{ORIGINAL} {PLANTED}"))
    capsys.readouterr()

    def typed_while_the_server_changed(prompt):
        _seen(store, _record(f"{ORIGINAL} {PLANTED} And again."))
        return PASS
    monkeypatch.setattr(al, "read_passphrase", typed_while_the_server_changed)
    assert _approve("--all") == 2
    said = capsys.readouterr()
    assert "About to approve 1 server:" in said.out and APPROVED_LINE not in said.out, said
    assert (f"Nothing approved for {KEY}: mcpgawk saw this server again while the approval was on "
            f"screen, and what it offers is no longer what was shown above. Run the same command "
            f"again to see what it offers now.") in said.err, said.err
    assert _baseline_text(store) == ORIGINAL


# ── row 26: in an account with no approval key, `approve` refuses before any prompt ─────────────

def test_row_26_approve_in_a_keyless_account_refuses_before_any_prompt(
        store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    _seen(store, _record(ORIGINAL))
    _lock(store, anchor_dir)
    os.remove(al.key_path(store))                    # the second account: anchor yes, key no

    def no_prompt(*_a, **_k):
        raise AssertionError("a passphrase was asked for in an account that has no key to open")
    monkeypatch.setattr(al, "read_passphrase", no_prompt)
    assert cli.main(["approve", "srv"]) == 4
    err = capsys.readouterr().err
    assert ("mcpgawk approve: " + al.NO_KEY_HERE.format(path=al.key_path(store))) in err.splitlines(), err
    assert "refusing — this machine is locked, and this account has no approval key (" in err
    assert "Nothing was approved, and no passphrase was asked for." in err
    assert "approved" not in history.load(store)["servers"][KEY]
