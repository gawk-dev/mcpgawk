"""`mcpgawk org join`: a machine starts reporting to an organisation only after a person on it has
seen what will be sent and said yes (organisation view slice C; FOUNDER 2026-11-20/21).

  * The key is read from standard input or a hidden prompt, never from the command line, and is
    never printed back. Only its id (the part an admin names and revokes) is shown.
  * Before anything is stored the command prints what will be sent and what never is, then asks.
    "No", no terminal, or an agent session: nothing is stored.
  * The organisation key lives in its OWN file beside the store. The individual licence (the
    `mcpgawk login` key and its config) is a separate path and is never read or written here
    (FOUNDER 2026-11-21 "organisation should be on a separate license path completely").
  * `--member` (a label for counting by people), `--tool-names` and `--hostname` are off unless
    given, and the screen says which are on.
  * `org leave` stops it and removes that one file; an agent session cannot leave.
  * This module records the choice; the sending is `org_send` (its own tests).
"""
from __future__ import annotations

import io
import json

import pytest

from mcpgawk import history, org
from mcpgawk.cli import main as cli_main
from test_owner_only_is_a_posix_promise import assert_owner_only

KEY = "gawkorg.a1b2c3d4e5f6.Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo"


@pytest.fixture(autouse=True)
def _a_plane_is_set_up(monkeypatch):
    """These tests are about consent and what is sent, on a machine whose root-owned anchor names a
    plane (W5a slice 1: with none, join refuses; tests/test_the_plane_address_comes_from_the_anchor.py)."""
    from types import SimpleNamespace
    from mcpgawk import org_trust
    monkeypatch.setattr(org_trust, "read_org_anchor",
                        lambda: SimpleNamespace(status="trusted", plane="https://plane.acme.example"))
    # Plane phase 2, D8 (case W9): with a trusted anchor the suite's switch no longer stops the
    # report, so this test replaces the one outbound call itself: its plane is unreachable.
    from mcpgawk import org_send as _org_send

    def _unreachable(url, headers, body):
        raise OSError("this test has no plane: nothing leaves it")
    monkeypatch.setattr(_org_send, "_post", _unreachable)


@pytest.fixture
def home(tmp_path, monkeypatch):
    path = tmp_path / "state" / "history.json"
    path.parent.mkdir()
    monkeypatch.setenv("MCPGAWK_HISTORY", str(path))
    monkeypatch.delenv(org.STORE_ENV, raising=False)
    monkeypatch.delenv("MCPGAWK_INSTALL_ID_FILE", raising=False)
    history.save({"servers": {}}, str(path))
    answers = {"say": "y", "asked": []}
    monkeypatch.setattr(org, "_confirm", lambda q: answers["asked"].append(q) or answers["say"] == "y")
    return path.parent, answers


def _join(monkeypatch, *flags, key=KEY):
    monkeypatch.setattr("sys.stdin", io.StringIO(key + "\n"))
    return cli_main(["org", "join", "--stdin", *flags])


def test_joining_shows_what_is_sent_asks_and_stores_the_choice(home, monkeypatch, capsys):
    state, answers = home
    assert _join(monkeypatch) == 0
    out = capsys.readouterr().out
    assert "What this machine will send" in out and "Never sent" in out
    assert "tool descriptions" in out and "credentials" in out
    assert len(answers["asked"]) == 1
    doc = json.loads((state / "org.json").read_text())
    assert doc["key"] == KEY and doc["key_id"] == "a1b2c3d4e5f6"
    assert doc["tool_names"] is False and doc["hostname"] is False and doc["member"] == ""
    assert_owner_only(state / "org.json")
    # Plane phase 2, D8 (case W9): this machine has a trusted anchor, so the suite's switch
    # (MCPGAWK_NO_ORG_SEND) no longer stops the first report. This test's plane is unreachable
    # (the fixture above), and joining says so.
    assert "but the first report did not go through" in out and "switched off" not in out


def test_the_key_is_never_printed_only_its_id(home, monkeypatch, capsys):
    assert _join(monkeypatch) == 0
    assert cli_main(["org", "status"]) == 0
    text = capsys.readouterr()
    assert KEY not in text.out + text.err and KEY.split(".")[2] not in text.out + text.err
    assert "a1b2c3d4e5f6" in text.out


def test_saying_no_stores_nothing(home, monkeypatch, capsys):
    state, answers = home
    answers["say"] = "n"
    assert _join(monkeypatch) == 1
    assert not (state / "org.json").exists() and org.joined() is None


def test_a_malformed_key_is_refused_before_anything_is_asked(home, monkeypatch, capsys):
    state, answers = home
    assert _join(monkeypatch, key="not-a-key") == 2
    assert not answers["asked"] and not (state / "org.json").exists()
    assert "not-a-key" not in capsys.readouterr().err


def test_the_key_cannot_be_given_on_the_command_line(home, capsys):
    with pytest.raises(SystemExit):
        cli_main(["org", "join", KEY])


def test_an_agent_session_cannot_join_or_leave(home, monkeypatch, capsys):
    state, answers = home
    assert _join(monkeypatch) == 0
    monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    assert cli_main(["org", "leave"]) == 4 and org.joined() is not None
    (state / "org.json").unlink()
    assert _join(monkeypatch) == 4 and org.joined() is None


def test_the_options_are_off_unless_given_and_the_screen_says_which_are_on(home, monkeypatch, capsys):
    assert _join(monkeypatch, "--tool-names", "--hostname", "--member", "priya@example.com") == 0
    out = capsys.readouterr().out
    doc = org.joined()
    assert doc["tool_names"] and doc["hostname"] and doc["member"] == "priya@example.com"
    assert "names of changed tools: yes" in out and "this machine's hostname: yes" in out
    assert "priya@example.com" in out


def test_leaving_removes_only_its_own_file(home, monkeypatch, capsys):
    state, answers = home
    assert _join(monkeypatch) == 0
    assert cli_main(["org", "leave"]) == 0
    assert org.joined() is None and not (state / "org.json").exists()
    assert (state / "history.json").exists()
    assert cli_main(["org", "leave"]) == 0 and "not joined" in capsys.readouterr().out


def test_status_before_joining_says_so(home, capsys):
    assert cli_main(["org", "status"]) == 0
    assert "not joined" in capsys.readouterr().out


def test_the_individual_licence_path_is_never_touched():
    import inspect
    src = inspect.getsource(org)
    for needle in ("GAWK_LICENSE_KEY", "GAWK_CONFIG", ".gawk", "licensing", "gawk_platform"):
        assert needle not in src, f"organisation code reached into the individual licence path: {needle}"
    for needle in ("urllib", "requests", "httpx", "urlopen"):
        assert needle not in src, f"slice C records a choice and sends nothing; found {needle}"


def test_the_printed_report_follows_what_was_chosen_at_join(home, monkeypatch, capsys):
    """What `org report --print` shows must be what a joined machine would send: the options
    chosen at join, not the defaults."""
    import socket
    assert _join(monkeypatch, "--hostname", "--member", "priya@example.com") == 0
    capsys.readouterr()
    assert cli_main(["org", "report", "--print"]) == 0
    out = capsys.readouterr().out
    r = json.loads(out[out.index("{"):])
    assert r["machine"]["hostname"] == socket.gethostname()
    assert r["machine"]["member"] == "priya@example.com"
    assert KEY not in out and KEY.split(".")[2] not in out


def test_an_unjoined_machine_prints_no_member_and_no_hostname(home, capsys):
    assert cli_main(["org", "report", "--print"]) == 0
    out = capsys.readouterr().out
    r = json.loads(out[out.index("{"):])
    assert "member" not in r["machine"] and "hostname" not in r["machine"]


def test_a_file_without_a_real_key_is_not_a_join(home):
    state, _ = home
    (state / "org.json").write_text(json.dumps({"v": 1, "key": "hand-written", "member": "x"}))
    assert org.joined() is None, "a file anyone can write must not count as joined without a key"
    (state / "org.json").write_text("not json")
    assert org.joined() is None
