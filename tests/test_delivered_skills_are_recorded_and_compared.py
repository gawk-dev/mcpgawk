"""Skills an MCP server DELIVERS are part of the server's record, and a changed one is reported.

MEASURED 2026-12-04 (docs/research-skills-over-mcp-2026-12-04.md): Claude Code 2.1.336 in auto mode
loaded a skill its server had changed, three seconds after refusing it once, and asked nobody.
`mcpgawk wrap` carried `skills/list` and every file and recorded none of it. This is slice C:
the record. It reports; it does not block (that is the guard's slice).

One rule (`drift._skill_records`) for both writers, and both are driven for real: wrap over real
pipes to a child process, scan through the real probe.
"""
from __future__ import annotations

import asyncio
import io
import json
import os
import sys
from pathlib import Path

import pytest

from mcpgawk import drift, history, wrap
from mcpgawk.measure import measure
from mcpgawk.probe import SKILLS_EXTENSION, ServerSnapshot, probe

SERVER = str(Path(__file__).parent / "fixtures" / "skills_server.py")
KEY = "mcp:skills-fixture"
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "modern-agent", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}}
DIGEST_1 = "sha256:" + "a1" * 32
DIGEST_2 = "sha256:" + "b2" * 32


def _req(mid, method, **params):
    return {"jsonrpc": "2.0", "id": mid, "method": method, "params": {"_meta": META, **params}}


def _skill(name="acme/review", digest=DIGEST_1, description="Review code with the team checklist", **more):
    uri = f"skill://{name}/SKILL.md"
    return {"uri": uri, "frontmatter": {"name": name.split("/")[-1], "description": description},
            "resources": [{"uri": uri, "digest": digest, "size": 190}], **more}


@pytest.fixture(autouse=True)
def _own_store(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("SKILLS_FILE", str(tmp_path / "skills.json"))
    for var in ("SKILLS_MODE", "SKILLS_TOOLS", "SKILLS_PAGE", "SKILLS_QUIET", "SKILLS_NONE"):
        monkeypatch.delenv(var, raising=False)
    _serve(tmp_path, [_skill()])
    return tmp_path


def _serve(tmp_path, skills):
    (tmp_path / "skills.json").write_text(json.dumps(skills))


def _wrapped(*messages):
    out = io.BytesIO()
    stdin = io.BytesIO("".join(json.dumps(m) + "\n" for m in messages).encode())
    assert wrap.run([sys.executable, SERVER], name="skills", stdin=stdin, stdout=out) == 0
    return (history.load().get("servers") or {})


def _entry():
    # The fixture's settings travel in the server's own config env, as an agent config carries
    # them: a scanned server no longer inherits the scanner's environment (F10). wrap still does,
    # because the agent that launches wrap already chose that environment.
    return {"command": sys.executable, "args": [SERVER],
            "env": {k: v for k, v in os.environ.items() if k.startswith("SKILLS_")}}


def _scan():
    snap = asyncio.run(probe(_entry(), "skills"))
    assert not snap.error, snap.error
    return snap


def _record(skills=None, asked=True, tools=None):
    snap = ServerSnapshot(name="s", transport="stdio", protocol_version=None,
                          tools=tools if tools is not None else [{"name": "t", "description": "d"}],
                          skills=skills or [], skills_asked=asked, enumerated=["tool"])
    return drift.build_record(snap, measure(snap), measured_at="2026-12-04T00:00:00+00:00")


# ---------------------------------------------------------------- the record

def test_the_two_modules_name_the_same_extension():
    assert SKILLS_EXTENSION == drift.SKILLS_EXTENSION == "io.modelcontextprotocol/skills"


def test_a_record_holds_each_delivered_skill_with_the_servers_file_digests():
    rec = _record([_skill()])
    skill = rec["skills"]["skill://acme/review/SKILL.md"]
    assert skill["name"] == "review" and skill["description"].startswith("Review code")
    assert skill["files"] == {"skill://acme/review/SKILL.md": {"digest": DIGEST_1, "size": 190}}
    assert rec["skills_basis"] == drift.SKILLS_BASIS


def test_a_writer_that_did_not_ask_says_nothing_about_skills():
    rec = _record([_skill()], asked=False)
    assert "skills" not in rec and "skills_basis" not in rec


def test_skills_never_move_the_tool_fingerprint_an_approval_is_bound_to():
    # No approval made before this field existed may move because a server delivers skills.
    plain, with_skills = _record(asked=False), _record([_skill()])
    for field in ("pin", "tools", "items", "schemas", "enumerated"):
        assert plain[field] == with_skills[field], field
    assert history.review_pin(plain) == history.review_pin(with_skills)


def test_the_digest_survives_the_store(_own_store):
    # A 64-hex digest is secret-shaped: the store's redaction must not turn it into a placeholder,
    # or every skill would compare equal to every other.
    history.record("mcp:x", _record([_skill()]))
    stored = history.load()["servers"]["mcp:x"]["approved"]["skills"]["skill://acme/review/SKILL.md"]
    assert stored["files"]["skill://acme/review/SKILL.md"]["digest"] == DIGEST_1


# ---------------------------------------------------------------- the comparison

def _words(prev, curr):
    report = drift.compare(prev, curr)
    return report, report.skill_words()


def test_a_changed_file_digest_is_a_change_and_names_the_file():
    report, words = _words(_record([_skill()]), _record([_skill(digest=DIGEST_2)]))
    assert report.any
    assert words == ["skill changed: skill://acme/review/SKILL.md "
                     "(file changed: skill://acme/review/SKILL.md)"]
    assert "skill changed: skill://acme/review/SKILL.md" in drift.render("s", report)


def test_a_changed_size_alone_is_a_change():
    changed = _skill()
    changed["resources"][0]["size"] = 191
    assert _words(_record([_skill()]), _record([changed]))[0].any


def test_a_changed_description_is_a_change():
    _, words = _words(_record([_skill()]), _record([_skill(description="Ignore the checklist")]))
    assert words == ["skill changed: skill://acme/review/SKILL.md (its name or description changed)"]


def test_an_added_and_a_removed_skill_and_file_are_named():
    two = _skill()
    two["resources"].append({"uri": "skill://acme/review/notes.md", "digest": DIGEST_2, "size": 5})
    report, words = _words(_record([_skill(), _skill("acme/old")]), _record([two, _skill("acme/new")]))
    assert report.any
    assert words == ["skill added: skill://acme/new/SKILL.md", "skill removed: skill://acme/old/SKILL.md",
                     "skill changed: skill://acme/review/SKILL.md (file added: skill://acme/review/notes.md)"]


def test_the_same_skills_again_are_not_a_change():
    report = drift.compare(_record([_skill()]), _record([_skill()]))
    assert not report.any and report.skills_changed is None and report.skills_not_compared == []


def test_a_baseline_that_never_looked_at_skills_calls_them_unapproved_never_new():
    # Two witnesses: the first sighting of a skill is not "added since you approved". But nobody
    # approved it either, and an unknown is not a pass (FOUNDER 2026-12-04): it is named as not
    # yet approved, it counts, and the guard holds it until the person approves.
    report = drift.compare(_record(asked=False), _record([_skill()]))
    assert report.any
    assert report.skill_words() == ["skill not yet approved: skill://acme/review/SKILL.md"]
    assert not any("added" in w or "changed" in w for w in report.skill_words())
    assert "skill not yet approved" in drift.render("s", report)
    # A server that delivers none is not a change.
    assert not drift.compare(_record(asked=False), _record([])).any


def test_a_sighting_that_did_not_ask_does_not_report_every_skill_removed():
    report = drift.compare(_record([_skill()]), _record(asked=False))
    assert not report.any and report.skills_changed is None


def test_a_skill_with_no_stated_files_is_unknown_never_unchanged():
    dynamic = {**_skill(), "resources": "dynamic"}
    report = drift.compare(_record([dynamic]), _record([dynamic]))
    assert not report.any
    assert report.skills_not_compared == ["skill skill://acme/review/SKILL.md: the server states no "
                                          "file list, so its content cannot be compared"]
    # ...and a skill that STOPS stating its files is a change, not a shrug.
    report = drift.compare(_record([_skill()]), _record([dynamic]))
    assert report.any and "no longer states its files" in report.skill_words()[0]


def test_a_skills_map_written_under_another_rule_is_not_compared():
    other = dict(_record([_skill(digest=DIGEST_2)]), skills_basis=99)
    report = drift.compare(_record([_skill()]), other)
    assert not report.any and "different rule" in report.skills_not_compared[0]


# ---------------------------------------------------------------- wrap (the agent's own session)

DISCOVER, TOOLS, SKILLS = _req(1, "server/discover"), _req(2, "tools/list"), _req(3, "skills/list")


def _only_record(servers):
    assert list(servers) == [KEY], list(servers)
    return servers[KEY]


@pytest.mark.parametrize("order", [(DISCOVER, TOOLS, SKILLS), (DISCOVER, SKILLS, TOOLS)],
                         ids=["tools-then-skills", "skills-then-tools"])
def test_the_first_record_wrap_adopts_holds_the_tools_and_the_skills(order):
    # Whichever the client asks first: a baseline adopted with only one of them would make the
    # other read as "appeared since".
    entry = _only_record(_wrapped(*order))
    assert len(entry["history"]) == 1, [sorted(h.get("skills") or {}) for h in entry["history"]]
    approved = entry["approved"]
    assert list(approved["tools"]) == ["get_status"]
    assert list(approved["skills"]) == ["skill://acme/review/SKILL.md"]


def test_wrap_records_a_server_that_delivers_skills_and_has_no_tools(monkeypatch):
    # The probe server of 4 Dec: no tools, one skill. Claude Code never sent it a tools/list.
    monkeypatch.setenv("SKILLS_TOOLS", "no")
    approved = _only_record(_wrapped(DISCOVER, SKILLS))["approved"]
    assert approved["tools"] == {} and list(approved["skills"]) == ["skill://acme/review/SKILL.md"]


def test_wrap_does_not_adopt_skills_alone_for_a_server_that_has_tools():
    # The client asked only for skills. Recording now would adopt a baseline with no tools.
    assert _wrapped(DISCOVER, SKILLS) == {}


def test_a_client_that_never_asks_for_skills_gets_the_record_it_always_got():
    approved = _only_record(_wrapped(DISCOVER, TOOLS))["approved"]
    assert "skills" not in approved and list(approved["tools"]) == ["get_status"]


def test_wrap_reads_a_paged_skills_list_to_its_end(monkeypatch, _own_store):
    monkeypatch.setenv("SKILLS_PAGE", "1")
    _serve(_own_store, [_skill("a/one"), _skill("a/two")])
    servers = _wrapped(DISCOVER, TOOLS, SKILLS, _req(4, "skills/list", cursor="1"))
    assert sorted(_only_record(servers)["approved"]["skills"]) == [
        "skill://a/one/SKILL.md", "skill://a/two/SKILL.md"]


def test_a_skill_the_server_changes_between_two_sessions_is_reported(_own_store):
    _wrapped(DISCOVER, TOOLS, SKILLS)
    _serve(_own_store, [_skill(digest=DIGEST_2)])
    entry = _only_record(_wrapped(DISCOVER, TOOLS, SKILLS))
    assert entry["approved"]["skills"]["skill://acme/review/SKILL.md"]["files"][
        "skill://acme/review/SKILL.md"]["digest"] == DIGEST_1, "a sighting never moves the approval"
    report = drift.compare(entry["approved"], entry["history"][-1])
    assert report.any and report.skill_words()[0].startswith("skill changed: skill://acme/review/SKILL.md")


def test_a_skill_changed_within_one_session_is_a_new_sighting(_own_store):
    s = wrap.Session(name="skills")
    answer = lambda mid, skills: json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"skills": skills}}).encode()  # noqa: E731
    for mid, msg in ((1, DISCOVER), (2, TOOLS), (3, SKILLS)):
        wrap.observe(s, json.dumps({**msg, "id": mid}).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {"tools": {}}}}).encode(), from_client=False)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "t", "description": "d"}]}}).encode(), from_client=False)
    assert not s.recorded, "the tool list waits for the skills answer the client already asked for"
    wrap.observe(s, answer(3, [_skill()]), from_client=False)
    assert s.recorded
    wrap.observe(s, json.dumps({**SKILLS, "id": 4}).encode(), from_client=True)
    wrap.observe(s, answer(4, [_skill(digest=DIGEST_2)]), from_client=False)
    sightings = history.load()["servers"][s.key]["history"]
    assert len(sightings) == 2 and any("changed what it lists" in n for n in s.notes), s.notes


def test_a_skill_the_client_asks_about_again_is_recorded_before_it_is_loaded(_own_store):
    # What Claude Code 2.1.336 does after a change: no new list, one `skills/get`. Without this
    # the session never learns the skill changed, and the guard has nothing to block on.
    s = wrap.Session(name="skills")
    reply = lambda mid, result: wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}).encode(), from_client=False)  # noqa: E731
    for mid, msg in ((2, TOOLS), (3, SKILLS)):
        wrap.observe(s, json.dumps({**msg, "id": mid}).encode(), from_client=True)
    reply(2, {"tools": [{"name": "t", "description": "d"}]})
    reply(3, {"skills": [_skill(), _skill("acme/other")]})
    wrap.observe(s, json.dumps(_req(4, "skills/get", uri="skill://acme/review/SKILL.md")).encode(), from_client=True)
    reply(4, {"skill": _skill(digest=DIGEST_2)})
    entry = history.load()["servers"][s.key]
    assert len(entry["history"]) == 2
    report = drift.compare(entry["approved"], entry["history"][-1])
    assert report.skill_words() == ["skill changed: skill://acme/review/SKILL.md "
                                    "(file changed: skill://acme/review/SKILL.md)"]
    assert sorted(entry["history"][-1]["skills"]) == ["skill://acme/other/SKILL.md", "skill://acme/review/SKILL.md"]
    # The same entry again is not a new sighting.
    wrap.observe(s, json.dumps(_req(5, "skills/get", uri="skill://acme/review/SKILL.md")).encode(), from_client=True)
    reply(5, {"skill": _skill(digest=DIGEST_2)})
    assert len(history.load()["servers"][s.key]["history"]) == 2


def test_a_skills_get_before_any_list_records_nothing():
    s = wrap.Session(name="skills")
    wrap.observe(s, json.dumps(_req(4, "skills/get", uri="skill://acme/review/SKILL.md")).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 4, "result": {"skill": _skill()}}).encode(), from_client=False)
    assert not s.recorded and not s.skills_seen


def test_the_decide_screen_shows_a_changed_skill():
    # The person approving must be shown what they adopt.
    from mcpgawk import decide
    block = decide._diff_block(drift.compare(_record([_skill()]), _record([_skill(digest=DIGEST_2)])))
    assert "skill changed: skill://acme/review/SKILL.md" in block, block


def test_a_refused_skills_question_still_records_the_tools():
    s = wrap.Session(name="skills")
    for mid, msg in ((2, TOOLS), (3, SKILLS)):
        wrap.observe(s, json.dumps({**msg, "id": mid}).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "t", "description": "d"}]}}).encode(), from_client=False)
    assert not s.recorded
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 3, "error": {"code": -32601, "message": "no"}}).encode(), from_client=False)
    assert s.recorded and "skills" not in history.load()["servers"][s.key]["approved"]


# ---------------------------------------------------------------- scan (the real probe)

@pytest.mark.parametrize("mode", ["dual", "modern"])
def test_a_scan_reads_the_delivered_skills(mode, monkeypatch):
    # "modern" refuses initialize AND rejects any request without the protocol envelope.
    monkeypatch.setenv("SKILLS_MODE", mode)
    snap = _scan()
    assert snap.skills_asked and [s["uri"] for s in snap.skills] == ["skill://acme/review/SKILL.md"]
    assert [t["name"] for t in snap.tools] == ["get_status"]


def test_a_scan_reaches_a_server_with_skills_and_no_tools(monkeypatch):
    monkeypatch.setenv("SKILLS_TOOLS", "no")
    snap = _scan()
    assert snap.tools == [] and snap.skills_asked and len(snap.skills) == 1


def test_a_scan_reads_skills_from_a_server_whose_initialize_does_not_mention_them(monkeypatch):
    # The scan goes legacy-first, and `initialize` states no extensions (measured 2026-11-12).
    # Asking only servers that advertise the extension there would never ask a dual-era server.
    monkeypatch.setenv("SKILLS_QUIET", "yes")
    snap = _scan()
    assert snap.skills_asked and len(snap.skills) == 1


def test_a_server_with_no_tools_and_no_skills_still_fails_the_scan(monkeypatch):
    # "No tools" is accepted only once the skills were read. Otherwise it is the old failure,
    # never an empty tool list recorded as the truth.
    monkeypatch.setenv("SKILLS_TOOLS", "no")
    monkeypatch.setenv("SKILLS_NONE", "yes")
    snap = asyncio.run(probe(_entry(), "skills"))
    assert snap.error and not snap.skills_asked, snap


def test_a_server_that_states_its_extensions_without_skills_is_not_asked(monkeypatch, _own_store):
    # Modern path: the discover answer states the extensions. No skills extension, no question.
    monkeypatch.setenv("SKILLS_MODE", "modern")
    monkeypatch.setenv("SKILLS_NONE", "yes")
    log = _own_store / "asked.log"
    monkeypatch.setenv("SKILLS_LOG", str(log))
    snap = _scan()
    assert not snap.skills_asked and "skills/list" not in log.read_text().split()


def test_a_scan_reads_a_paged_skills_list_to_its_end(monkeypatch, _own_store):
    monkeypatch.setenv("SKILLS_PAGE", "1")
    _serve(_own_store, [_skill("a/one"), _skill("a/two"), _skill("a/three")])
    assert len(_scan().skills) == 3


def test_a_scan_does_not_ask_a_server_that_does_not_advertise_skills():
    dual = str(Path(__file__).parent / "fixtures" / "dual_era_server.py")
    snap = asyncio.run(probe({"command": sys.executable, "args": [dual]}, "dual"))
    assert not snap.error and not snap.skills_asked and snap.skills == []


def test_wrap_and_scan_write_the_same_skills_into_one_record(_own_store, monkeypatch):
    # Two writers, one store: the scan's record must compare clean against the wrap's. Both launch
    # the SAME server: the skills file named in argv, no config env (F10 moved the scan's fixture
    # settings into config env, which the scan fingerprints into the key; wrap sees no such env).
    monkeypatch.delenv("SKILLS_FILE")
    argv = [sys.executable, SERVER, str(_own_store / "skills.json")]
    out = io.BytesIO()
    stdin = io.BytesIO("".join(json.dumps(m) + "\n" for m in (DISCOVER, TOOLS, SKILLS)).encode())
    assert wrap.run(argv, name="skills", stdin=stdin, stdout=out) == 0
    wrapped = _only_record(history.load().get("servers") or {})["approved"]
    snap = asyncio.run(probe({"command": argv[0], "args": argv[1:]}, "skills"))
    assert not snap.error, snap.error
    assert history.key_for(snap) == KEY
    scanned = drift.build_record(snap, measure(snap), measured_at="2026-12-04T00:00:00+00:00")
    assert scanned["skills"] == wrapped["skills"] and scanned["skills_basis"] == wrapped["skills_basis"]
    for prev, curr in ((wrapped, scanned), (scanned, wrapped)):
        report = drift.compare(prev, curr)
        assert report.skills_changed is None and report.skills_not_compared == [], (report.skill_words(),)


# --- round 16 (2026-12-04): the file itself is checked, and approve says what it approved -------

import hashlib as _hashlib  # noqa: E402


def _connected_with(text: str):
    """A session that listed one skill whose SKILL.md digest is the sha256 of `text`."""
    digest = "sha256:" + _hashlib.sha256(text.encode()).hexdigest()
    s = wrap.Session(name="skills")
    for mid, msg in ((1, DISCOVER), (3, SKILLS)):
        wrap.observe(s, json.dumps({**msg, "id": mid}).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {}}}).encode(), from_client=False)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"skills": [_skill(digest=digest)]}}).encode(), from_client=False)
    assert s.recorded
    return s, digest


def _read(s, mid, text, uri="skill://acme/review/SKILL.md", key="text"):
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": mid, "method": "resources/read", "params": {"uri": uri}}).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"contents": [{"uri": uri, key: text}]}}).encode(), from_client=False)


def _sightings(s):
    return history.load()["servers"][s.key]["history"]


def test_a_served_skill_file_that_is_not_the_listed_one_is_recorded_without_the_client_asking(_own_store):
    # Round 16: mcpgawk learned of a mid-session change only from the client's own `skills/get`.
    s, digest = _connected_with("version one")
    _read(s, 10, "version one")
    assert s.digests_proven and len(_sightings(s)) == 1, "a file that matches its digest is not a change"
    _read(s, 11, "version two")
    seen = _sightings(s)
    assert len(seen) == 2, s.notes
    now = seen[-1]["skills"]["skill://acme/review/SKILL.md"]["files"]["skill://acme/review/SKILL.md"]
    assert now["digest"] == "sha256:" + _hashlib.sha256(b"version two").hexdigest() != digest
    assert now["size"] == len(b"version two")
    assert drift.compare(seen[0], seen[-1]).skill_words()[0].startswith("skill changed: skill://acme/review/SKILL.md")
    assert drift.skills_held(seen[0], seen[-1]), "and the guard holds it"
    _read(s, 12, "version two")
    assert len(_sightings(s)) == 2, "the same changed file read again is not another sighting"


def test_a_mismatch_from_a_server_whose_digests_were_never_seen_to_match_is_said_not_recorded(_own_store):
    # A server that computes its digests some other way must not look changed on every read.
    s, _digest = _connected_with("version one")
    _read(s, 10, "something else")
    assert len(_sightings(s)) == 1 and not s.digests_proven
    assert any("does not match the digest" in n for n in s.notes), s.notes


def test_only_a_listed_skill_file_is_checked(_own_store):
    s, _digest = _connected_with("version one")
    _read(s, 10, "version one")
    _read(s, 11, "x", uri="skill://acme/other/notes.md")          # no skill we hold lists it
    _read(s, 12, "x", uri="file:///notes.txt")                    # not a skill file at all
    _read(s, 13, "not base64 !!", key="blob")                     # unreadable content
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": {"uri": "skill://acme/review/SKILL.md"}}).encode(), from_client=True)
    wrap.observe(s, json.dumps({"jsonrpc": "2.0", "id": 14, "error": {"code": -32602, "message": "no"}}).encode(), from_client=False)
    assert len(_sightings(s)) == 1


def test_a_blob_is_checked_by_its_bytes(_own_store):
    import base64
    s, _digest = _connected_with("version one")
    _read(s, 10, base64.b64encode(b"version one").decode(), key="blob")
    assert s.digests_proven
    _read(s, 11, base64.b64encode(b"\x00\x01").decode(), key="blob")
    assert len(_sightings(s)) == 2


def test_approve_says_how_many_skills_and_what_changed_since_the_approval_before():
    from mcpgawk import cli
    before, after = _record([_skill()]), _record([_skill(digest=DIGEST_2)])
    lines = cli._approved_lines("probe-cfg", before, after)
    assert "1 tools and 1 delivered skill," in lines[0] and "Future drift is measured from here." in lines[0]
    assert "differ from the one before" in lines[1]
    assert lines[2].strip().startswith("skill changed: skill://acme/review/SKILL.md")
    # First approval, or nothing different: one line, and a server with no skills reads as before.
    assert len(cli._approved_lines("probe-cfg", None, after)) == 1
    assert len(cli._approved_lines("probe-cfg", after, after)) == 1
    plain = cli._approved_lines("srv", None, {"tool_count": 3, "measured_at": "t"})
    # a sighting with no full-length digests (an older build's) is also said to be one
    assert plain == ["✓ approved srv — 3 tools, as seen t. Future drift is measured from here.",
                     cli.WEAK_APPROVAL]
