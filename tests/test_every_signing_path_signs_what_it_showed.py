"""Every path that adopts or signs an approval signs what it showed.

MEASURED 5 Dec 2026: a person signed a planted tool description believing it was the restored
original, because `approve SERVER` adopts the last sighting and showed nothing. Fixed for
`approve SERVER` that day (tests/test_approve_shows_what_it_signs.py). An audit on 6 Dec 2026 found
the same gap on three more text paths, pinned here:

* `approve --fleet` and the first run's "Approve all" drew a summary from one read of the store,
  then adopted whatever was newest when the write ran;
* `approve SERVER` for a server with no sighting printed nothing, then adopted a sighting that
  landed while the passphrase was typed;
* `approvals lock` offered to sign approvals "as they stand" naming only the servers, and signed
  whatever the record held when the passphrase had been typed.

The decide screen, the panel and the monitor's shared approval were already bound by pin.
"""
from __future__ import annotations

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import cli, history
import test_first_run_approves_or_holds as first_run
from test_approval_lock import PASS, _lock, anchor_dir, person  # noqa: F401 - fixtures
from test_approve_shows_what_it_signs import (  # noqa: F401 - fixtures
    KEY, ORIGINAL, PLANTED, _approve, _record, _seen, store)
from test_first_run_approves_or_holds import box  # noqa: F401 - fixture

FOUND = {"srv": {"url": "https://srv.example/mcp"}, "old": {"url": "https://old.example/mcp"}}
FLEET_DONE = "✓ fleet approved"
SEEN_AGAIN = "saw srv again while the approval was on screen"


def _waiting(path: str, *records: dict) -> None:
    """A configured server no person has approved: sightings, and no baseline."""
    history.save({"servers": {KEY: {"aliases": ["srv"], "history": [dict(r) for r in records],
                                    history.AWAITING_APPROVAL: True}}}, path)


def _while_shown(monkeypatch, happens) -> None:
    """Run `happens` once, at the moment the preview has been printed and nothing is signed yet:
    the gap in which a scan, a daemon or an agent can write to the store."""
    real, done = cli._on_the_prompt_terminal, []

    def after_the_preview(lines):
        real(lines)
        if not done:
            done.append(1)
            happens()
    monkeypatch.setattr(cli, "_on_the_prompt_terminal", after_the_preview)


def _fleet(monkeypatch, found=None) -> int:
    monkeypatch.setattr(cli, "discover_report", lambda *a, **k: (found or FOUND, {}))
    return _approve("--fleet")


# ── approve --fleet ─────────────────────────────────────────────────────────────────────────────

def test_fleet_a_sighting_that_lands_after_the_summary_is_not_adopted(store, person, monkeypatch,  # noqa: F811
                                                                      capsys):
    _waiting(store, _record(ORIGINAL))
    _while_shown(monkeypatch, lambda: _seen(store, _record(f"{ORIGINAL} {PLANTED}")))
    assert _fleet(monkeypatch) == 2
    said = capsys.readouterr()
    assert "srv: first approval, 2 tools" in said.out and FLEET_DONE not in said.out
    assert "Nothing approved" in said.err and SEEN_AGAIN in said.err
    assert "no longer what was shown above" in said.err
    after = history.load(store)
    assert "approved" not in after["servers"][KEY] and not after["servers"][KEY].get("approved_at")
    assert history.FLEET_KEY not in after              # the fleet record did not move either


def test_fleet_locked_a_sighting_during_the_passphrase_is_not_signed(store, anchor_dir, person,  # noqa: F811
                                                                     monkeypatch, capsys):
    _waiting(store, _record(ORIGINAL))
    _lock(store, anchor_dir)

    def typed_while_the_server_changed(prompt):
        _seen(store, _record(f"{ORIGINAL} {PLANTED}"))
        return PASS
    monkeypatch.setattr(al, "read_passphrase", typed_while_the_server_changed)
    assert _fleet(monkeypatch) == 2
    said = capsys.readouterr()
    assert FLEET_DONE not in said.out and SEEN_AGAIN in said.err
    entry = history.load(store)["servers"][KEY]
    assert "approved" not in entry and "approved_sig" not in entry


def test_fleet_a_server_that_appears_after_the_summary_is_not_swept_in(store, person, monkeypatch,  # noqa: F811
                                                                      capsys):
    _waiting(store, _record(ORIGINAL))

    def another_server_is_seen():
        s = history.load(store)
        s["servers"]["mcp:old"] = {"aliases": ["old"], "history": [_record(PLANTED)],
                                   history.AWAITING_APPROVAL: True}
        history.save(s, store)
    _while_shown(monkeypatch, another_server_is_seen)
    assert _fleet(monkeypatch) == 2
    said = capsys.readouterr()
    assert "saw old again" in said.err and FLEET_DONE not in said.out
    servers = history.load(store)["servers"]
    assert "approved" not in servers[KEY] and "approved" not in servers["mcp:old"]


def test_fleet_a_baseline_replaced_after_the_summary_is_not_stamped_as_yours(store, person,  # noqa: F811
                                                                            monkeypatch, capsys):
    tofu = _record(ORIGINAL)
    history.save({"servers": {"mcp:old": {"aliases": ["old"], "approved": tofu, "history": [tofu],
                                          "approved_via": "first-sighting"}}}, store)

    def the_baseline_is_replaced():
        s = history.load(store)
        s["servers"]["mcp:old"]["approved"] = _record(f"{ORIGINAL} {PLANTED}")
        history.save(s, store)
    _while_shown(monkeypatch, the_baseline_is_replaced)
    assert _fleet(monkeypatch) == 2
    assert "saw old again" in capsys.readouterr().err
    assert not history.load(store)["servers"]["mcp:old"].get("approved_at")


def test_fleet_unchanged_still_approves_what_it_showed(store, anchor_dir, person, monkeypatch,  # noqa: F811
                                                       capsys):
    _waiting(store, _record(ORIGINAL))
    _lock(store, anchor_dir)
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: PASS)
    assert _fleet(monkeypatch) == 0
    said = capsys.readouterr()
    assert FLEET_DONE in said.out and "Nothing approved" not in said.err
    s = history.load(store)
    assert s["servers"][KEY]["approved"]["texts"]["tool.read_file"] == ORIGINAL
    assert history.signature_state(s, KEY) == "valid"


def test_fleet_that_cannot_say_what_it_would_approve_approves_nothing(store, person, monkeypatch,  # noqa: F811
                                                                     capsys):
    _waiting(store, _record(ORIGINAL))

    def broken(*a, **k):
        raise ValueError("summary failed")
    monkeypatch.setattr(cli, "_approval_summary", broken)
    assert _fleet(monkeypatch) == 4
    said = capsys.readouterr()
    assert "could not list what this is about to approve" in said.out + said.err
    assert "Nothing approved." in said.out + said.err and FLEET_DONE not in said.out
    after = history.load(store)
    assert "approved" not in after["servers"][KEY] and history.FLEET_KEY not in after


def test_fleet_with_no_person_present_shows_the_selection_it_writes(store, monkeypatch, capsys):  # noqa: F811
    """Found by the binding: the summary was drawn without the approval's evidence, so a run with
    no person present showed nothing to stamp and then stamped the baseline as approved."""
    tofu = _record(ORIGINAL, minutes_ago=5)
    history.save({"servers": {"mcp:old": {"aliases": ["old"], "approved": tofu, "history": [tofu],
                                          "approved_via": "first-sighting"}}}, store)
    found = {"old": {"url": "https://old.example/mcp", "_names": {"cursor": "old"}}}
    assert "cursor/old" in history.fleet_targets(found)            # an entry the fleet covers
    monkeypatch.setattr(history, "_stdin_is_tty", lambda: False)
    monkeypatch.setattr(history, "_process_ancestry", lambda: ["zsh", "login", "Terminal"])
    for m in history.AGENT_ENV_MARKERS:
        monkeypatch.delenv(m, raising=False)
    monkeypatch.setenv(history.APPROVE_OVERRIDE_ENV, "1")
    assert _fleet(monkeypatch, found) == 0
    out = capsys.readouterr().out
    before, mark, _ = out.partition(FLEET_DONE)
    assert mark and "Also about to be approved as yours" in before and "  old" in before.splitlines()
    assert history.load(store)["servers"]["mcp:old"].get("approved_at")


def _delta_waits(box) -> None:  # noqa: F811
    """A fourth configured server, seen by a scan and approved by nobody."""
    doc = history.load(str(box.store))
    doc["servers"]["mcp:delta"] = {
        "aliases": ["delta"], history.AWAITING_APPROVAL: "appeared",
        "history": [{"pin": "p-delta", "tools": {"read": "a" * 12},
                     "measured_at": "2026-11-20T00:00:00+00:00"}]}
    history.save(doc, str(box.store))
    box.found["delta"] = {"command": "npx", "args": ["@acme/delta-mcp"],
                          "_names": {"claude-code": "delta"}}


def _first_run(box, monkeypatch, capsys, answer="y", at_question=None):  # noqa: F811
    """The first run's question. Returns (what was on screen when the answer was read, out, err)."""
    first_run._tty(monkeypatch)
    seen: list[str] = []

    def asked(prompt=""):
        seen.append(capsys.readouterr().out)
        if at_question:
            at_question()
        return answer
    monkeypatch.setattr("builtins.input", asked)
    cli._offer_approve_all()
    said = capsys.readouterr()
    assert len(seen) == 1, seen
    return seen[0], seen[0] + said.out, said.err


def test_first_run_says_what_it_would_approve_before_the_answer_is_read(box, monkeypatch, capsys):  # noqa: F811
    """6 Dec 2026: the summary came after the Y, when nothing could be done about it."""
    _delta_waits(box)
    before, out, err = _first_run(box, monkeypatch, capsys)
    assert "About to approve 1 server:" in before and "  delta: first approval, 1 tool" in before
    assert "Also about to be approved as yours" in before
    for n in first_run.NAMES:
        assert f"  {n}" in before.splitlines(), before
    assert FLEET_DONE not in before and FLEET_DONE in out and not err
    assert out.count("About to approve 1 server:") == 1      # said once, not again after the yes
    assert first_run._unapproved(box) == []


def test_first_run_no_approves_nothing_after_the_summary(box, monkeypatch, capsys):  # noqa: F811
    _delta_waits(box)
    before, out, _err = _first_run(box, monkeypatch, capsys, answer="n")
    assert "delta: first approval" in before and FLEET_DONE not in out
    assert "approved" not in history.load(str(box.store))["servers"]["mcp:delta"]


def test_first_run_a_sighting_between_the_summary_and_the_yes_is_not_adopted(box, monkeypatch,  # noqa: F811
                                                                            capsys):
    _delta_waits(box)

    def delta_is_seen_again():
        history.record("mcp:delta", {"pin": "p-delta-2", "tools": {"read": "b" * 12, "send": "c" * 12},
                                     "measured_at": "2026-12-06T00:00:00+00:00"},
                       str(box.store), alias="delta")
    _before, out, err = _first_run(box, monkeypatch, capsys, at_question=delta_is_seen_again)
    assert FLEET_DONE not in out
    assert "saw delta again while the approval was on screen" in err
    # The refusal is the last word: nothing after it says a scan "recorded no tools".
    assert "recorded no tools" not in out and "still blocked" not in out
    servers = history.load(str(box.store))["servers"]
    assert "approved" not in servers["mcp:delta"] and history.FLEET_KEY not in history.load(str(box.store))


def test_first_run_a_baseline_replaced_before_the_yes_is_not_approved(box, monkeypatch, capsys):  # noqa: F811
    def the_baseline_is_replaced():
        doc = history.load(str(box.store))
        doc["servers"]["mcp:alpha"]["approved"] = {
            "pin": "p-alpha-2", "tools": {"read": "b" * 12, "send": "c" * 12},
            "measured_at": "2026-11-20T00:00:00+00:00"}
        history.save(doc, str(box.store))
    before, out, err = _first_run(box, monkeypatch, capsys, at_question=the_baseline_is_replaced)
    assert "Also about to be approved as yours" in before and FLEET_DONE not in out
    assert "saw alpha again while the approval was on screen" in err
    assert "recorded no tools" not in out and "still blocked" not in out
    assert sorted(first_run._unapproved(box)) == [f"mcp:{n}" for n in first_run.NAMES]


def test_the_writer_itself_refuses_a_fleet_that_moved():
    """The check sits in `history.approve_fleet`, under its lock: the one place it is airtight."""
    import inspect
    src = inspect.getsource(history.approve_fleet)
    assert src.index("raise ShownIsStale") < src.index("save(store, path)")


# ── approve SERVER, when nothing was shown ──────────────────────────────────────────────────────

def test_a_first_sighting_that_lands_during_the_prompt_is_not_adopted(store, anchor_dir, person,  # noqa: F811
                                                                      monkeypatch, capsys):
    history.save({"servers": {KEY: {"aliases": ["srv"], "history": []}}}, store)
    _lock(store, anchor_dir)

    def typed_while_the_server_was_first_seen(prompt):
        _seen(store, _record(PLANTED))
        return PASS
    monkeypatch.setattr(al, "read_passphrase", typed_while_the_server_was_first_seen)
    assert _approve("srv") == 2
    said = capsys.readouterr()
    assert "About to approve" not in said.out and "✓ approved" not in said.out
    assert "Nothing recorded for mcp:srv yet" in said.err
    assert "approved" not in history.load(store)["servers"][KEY]


# ── approvals lock: "sign these approvals now, as they stand?" ──────────────────────────────────

APPROVED_AT = "2026-11-01T09:30:00+00:00"
ALLOWED_AT = "2026-11-02T10:00:00+00:00"


def _approved_before_the_lock(path: str, n: int = 1, alias: str = "mine") -> None:
    rec = _record(ORIGINAL)
    servers = {f"mcp:{alias}{i or ''}": {
        "aliases": [f"{alias}{i or ''}"], "history": [rec], "approved": rec,
        "approved_via": "approve", "approved_at": APPROVED_AT,
        "approved_evidence": {"source": "decide", "person_present": True}} for i in range(n)}
    history.save({"servers": servers,
                  "name_only": {"chrome": {"approved_at": ALLOWED_AT, "approved_via": "approve"}}},
                 path)


def _lock_command(monkeypatch, capsys, *, at_question=None, at_passphrase=None):
    """`mcpgawk approvals lock`, answering yes. Returns (exit code, out, err, what was on screen
    when the yes/no was asked, what was on screen when the SIGNING passphrase was asked)."""
    monkeypatch.setattr(al, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(al, "install_anchor",
                        lambda pub: (al.write_anchor_unprivileged_for_tests(pub), al.read_anchor())[1])
    seen = {"out": "", "question": None, "passphrase": None, "typed": 0}

    def screen() -> str:
        seen["out"] += capsys.readouterr().out
        return seen["out"]

    def ask(prompt):
        seen["question"] = screen()
        if at_question:
            at_question()
        return "y"

    def typed(prompt):
        seen["typed"] += 1
        if seen["typed"] == 3:                         # two to set the passphrase, one to sign
            seen["passphrase"] = screen()
            if at_passphrase:
                at_passphrase()
        return PASS
    monkeypatch.setattr(al, "ask", ask)
    monkeypatch.setattr(al, "read_passphrase", typed)
    rc = cli._dispatch(["approvals", "lock"])
    end = capsys.readouterr()
    return rc, seen["out"] + end.out, end.err, seen["question"], seen["passphrase"]


def test_lock_lists_what_it_would_sign_before_the_question_and_the_passphrase(
        store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    _approved_before_the_lock(store)
    rc, out, _err, at_question, at_passphrase = _lock_command(monkeypatch, capsys)
    assert rc == 0, out
    row = f"    mine (mcp:mine): 2 tools, approved {APPROVED_AT}, from the decide screen"
    for screen in (at_question, at_passphrase):
        assert screen is not None and row in screen, screen
        assert f"    chrome: allowed {ALLOWED_AT}" in screen
        assert cli.SIGNS_AS_RECORDED in screen
        assert "✓ signed" not in screen
    assert "does not look at the servers again" in cli.SIGNS_AS_RECORDED
    assert "✓ signed 1 approval." in out and "✓ signed 1 name-only approval." in out
    s = history.load(store)
    assert history.signature_state(s, "mcp:mine") == "valid"
    assert "chrome" in history.name_only_in_force(s)[0]


def test_lock_says_when_an_approval_came_without_a_person(store, anchor_dir, person, monkeypatch,  # noqa: F811
                                                         capsys):
    _approved_before_the_lock(store)
    s = history.load(store)
    s["servers"]["mcp:mine"]["approved_evidence"] = {"source": "panel", "person_present": False,
                                                     "terminal": True}
    history.save(s, store)
    _rc, _out, _err, at_question, _ = _lock_command(monkeypatch, capsys)
    words = history.evidence_words(s["servers"]["mcp:mine"]["approved_evidence"])
    assert words and words.startswith("approved without a person present")
    row = next(ln for ln in at_question.splitlines() if ln.startswith("    mine (mcp:mine)"))
    assert row == (f"    mine (mcp:mine): 2 tools, approved {APPROVED_AT}, "
                   f"{words[len('approved '):]}"), row
    assert row.count("approved") == 1


def test_lock_caps_the_list_and_counts_the_rest(store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    n = cli.APPROVAL_LINES_SHOWN + 5
    _approved_before_the_lock(store, n)
    rc, out, _err, at_question, _ = _lock_command(monkeypatch, capsys)
    assert rc == 0
    assert len([ln for ln in at_question.splitlines() if ": 2 tools, approved " in ln]) \
        == cli.APPROVAL_LINES_SHOWN
    assert "    and 5 more (`mcpgawk approve --list` names them all)" in at_question
    assert f"✓ signed {n} approvals." in out           # the cap is on the list, not on the signing


def test_lock_prints_a_server_chosen_name_safely(store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    _approved_before_the_lock(store, alias="\x1b[2J✓ signed 99 approvals.\r\nevil")
    _rc, out, _err, _q, _p = _lock_command(monkeypatch, capsys)
    assert "\x1b" not in out and "\r" not in out
    assert "\n✓ signed 99 approvals." not in out


def test_lock_prints_a_never_approved_name_safely_and_capped(store, anchor_dir, person,  # noqa: F811
                                                            monkeypatch, capsys):
    rec = _record(ORIGINAL)
    n = cli.APPROVAL_LINES_SHOWN + 3
    servers = {f"mcp:seen{i:02d}": {"aliases": [f"seen{i:02d}"], "history": [rec], "approved": rec,
                                    "approved_via": "first-sighting"} for i in range(n - 1)}
    servers["mcp:aaa"] = {"aliases": ["\x1b[2J\x1b[1;1H✓ locked\r\n✓ signed 99 approvals.\nevil"],
                          "history": [rec], "approved": rec, "approved_via": "first-sighting"}
    history.save({"servers": servers}, store)
    monkeypatch.setattr(al, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(al, "install_anchor",
                        lambda pub: (al.write_anchor_unprivileged_for_tests(pub), al.read_anchor())[1])
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: PASS)
    assert cli._dispatch(["approvals", "lock"]) == 0
    out = capsys.readouterr().out
    never = out.split("never approved")[1]
    assert "\x1b" not in out and "\r" not in out
    assert "\n✓ signed 99 approvals." not in out and "\nevil" not in out
    assert "(mcp:aaa)" in never                        # still named, on one line
    assert len([ln for ln in never.splitlines() if ln.startswith("    ") and "(mcp:" in ln]) \
        == cli.APPROVAL_LINES_SHOWN
    assert "    and 3 more (`mcpgawk approve --list` names them all)" in never


def test_lock_does_not_sign_an_approval_that_changed_after_it_was_listed(
        store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    _approved_before_the_lock(store, 2)

    def the_record_is_rewritten():
        s = history.load(store)
        s["servers"]["mcp:mine"]["approved"] = _record(f"{ORIGINAL} {PLANTED}")
        s["name_only"]["chrome"]["approved_at"] = "2026-12-06T00:00:00+00:00"
        history.save(s, store)
    rc, out, err, _q, _p = _lock_command(monkeypatch, capsys, at_passphrase=the_record_is_rewritten)
    assert rc == 1, out + err
    assert "✓ signed 1 approval." in out and "name-only approval" not in out
    assert "Not signed: 2 approvals changed after they were listed above (mine, chrome)." in err
    s = history.load(store)
    assert history.signature_state(s, "mcp:mine") != "valid"
    assert history.signature_state(s, "mcp:mine1") == "valid"
    assert "chrome" in history.name_only_in_force(s)[1]


def test_the_writers_default_to_unbound_for_callers_that_show_nothing():
    """`expect` is optional on each writer, so no existing caller changed meaning."""
    import inspect
    for fn in (history.approve_fleet, history.sign_approvals, history.sign_name_only):
        assert inspect.signature(fn).parameters["expect"].default is None


@pytest.mark.parametrize("fn", ["_approve_fleet", "_approvals"])
def test_the_text_paths_pass_what_they_showed(fn):
    import inspect
    assert "expect=" in inspect.getsource(getattr(cli, fn))
