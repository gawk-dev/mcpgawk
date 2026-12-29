"""`mcpgawk org managed-files --print --form FORM`: the Claude Code guard hook in every delivery
form (phase 3, item A, docs/spec-plane-phase3-2026-12-26.md; plan D32).

The non-negotiables, written before the feature:
  1. no form's output holds the key that makes Claude Code combine managed sources;
  2. the `file` form is byte for byte what 0.1.110 printed (the literals below, typed here, never
     taken from the renderer);
  3. every form carries the same settings (each form is parsed back by a parser written HERE);
  4. printing writes nothing but the two output streams;
  5. the preferences domain, the registry key and the value name are managed_policy's own.

What "the same settings" proves: that mcpgawk's renderers agree with each other and with mcpgawk's
own readers. It proves nothing about Claude Code on a managed machine (item F, not run).
"""
from __future__ import annotations

import builtins
import io
import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from mcpgawk import cli, guard, managed_policy, org_check, org_managed, staleness

#: The suite replaces both readers for every test (tests/public_conftest.py), so the real ones are
#: taken here, at import, for the tests that feed them a made-up registry.
REAL_WINDOWS_REGISTRY = managed_policy._windows_registry
REAL_MDM_PLISTS = managed_policy._mdm_plists

posix_only = pytest.mark.skipif(sys.platform.startswith("win"),
                                reason="the literals below are the POSIX command and paths")

PY = "/usr/local/share/mcpgawk/tools/mcpgawk/bin/python"
SCRIPT = "/usr/local/share/mcpgawk/tools/mcpgawk/lib/guard_hook.py"
MERGE_KEY = "managedSourcesBehavior"
FORMS = ("file", "profile", "profile-keys", "registry", "server")
NEW_FORMS = FORMS[1:]

# ------------------------------------------------------------------ 0.1.110's output, typed here #
FILE_STDOUT = r'''{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__.*|Skill|ReadMcpResourceTool",
        "hooks": [
          {
            "type": "command",
            "command": "\"/usr/local/share/mcpgawk/tools/mcpgawk/bin/python\" -E -s -c \"import sys;del sys.path[0];import io,os;a=sys.argv;s=a[1];sys.argv=a[1:4];o=os.path.isfile(s);e=a[4:5]+[a[0]];o or print(a[5:6] and a[5],file=sys.stderr);o or sys.exit(int(e[0]) if e[0].isdigit() else 2);__file__=s;exec(io.open_code(s).read())\" \"/usr/local/share/mcpgawk/tools/mcpgawk/lib/guard_hook.py\" --format claude 2 \"mcpgawk-guard cannot run: its hook file is missing, so this MCP call is BLOCKED on this locked or managed machine. Fix: run mcpgawk guard install\" || { case $? in 126|127) echo \"mcpgawk-guard cannot run: this account cannot start the Python its hook names (missing, or in a folder this account cannot open), so this MCP call is BLOCKED. Fix: if you installed mcpgawk, run mcpgawk guard install; if your organisation placed this hook, ask your administrator to install mcpgawk where every account can run it (mcpgawk org managed-files --print says how)\" >&2;; esac; exit 2; }  # mcpgawk-guard",
            "timeout": 10,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
'''

FILE_STDERR = (
    "Place this file at /managed/ClaudeCode/managed-settings.d/50-mcpgawk-guard.json (an "
    "administrator does this; it needs admin rights).\n"
    "Claude Code then runs mcpgawk's guard hook on every MCP call on this machine, and a user's "
    "own settings cannot turn it off.\n"
    "Claude Code uses this file only when it has no higher-ranked managed source: server-managed "
    "settings, or a device-management policy, that carries a policy setting. With one of those, "
    "Claude Code ignores this file and the hook in it, unless your administrator has set that "
    "source to combine sources. To see which source is in use, run /status in Claude Code and "
    "read \"Setting sources\". mcpgawk does not check for server-managed settings. This is from "
    "Claude Code's own documentation as read on 25 Dec 2026; mcpgawk has not measured it on a "
    "managed machine.\n"
    "If the hook cannot run, Claude Code 2.1.295 or later blocks the call.\n"
    "To keep Claude Code at a version where that holds, set \"requiredMinimumVersion\": "
    "\"2.1.295\" in your organisation's own managed-settings.json. A Claude Code older than "
    "2.1.163 ignores this setting. This file does not set it: Claude Code lets a later managed "
    "file replace an earlier one's value, so this file could lower a higher minimum you already "
    "set.\n"
    "The file names this install's Python and hook script, which every account on this machine "
    "can run: keep mcpgawk installed where it is. If an account cannot run them, its MCP calls "
    "are blocked.\n"
    "Claude Code only: other agents on this machine are not covered by this file.\n")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fixed install (so the output is a literal), Claude Code's managed folder at a fixed path
    that does not exist, no other managed source, and a home in tmp that is watched."""
    monkeypatch.setattr(sys, "executable", PY)
    monkeypatch.setattr(guard, "hook_script_path", lambda: Path(SCRIPT))
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [Path("/managed/ClaudeCode")])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [])
    monkeypatch.setattr(managed_policy, "_windows_registry", lambda: [])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: tmp_path / "no-remote.json")
    # The every-account refusal has its own tests; here it is off unless a test turns it on.
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return tmp_path


def _printed(capsys, *argv):
    code = cli.main(["org", "managed-files", *argv])
    got = capsys.readouterr()
    return code, got.out, got.err


def _form(capsys, form, *more):
    code, out, err = _printed(capsys, "--print", "--form", form, *more)
    assert code == 0, err
    return out, err


# ------------------------------------------------------------- parsers, one per form, written here #
# None of these calls org_managed. Each reads the printed text the way the place it is bound for
# is documented to read it, and gives back plain Python values.

def _plist_value(node: ET.Element):
    """One plist XML value. Only the types a settings document may hold; anything else fails."""
    if node.tag == "dict":
        kids = list(node)
        assert len(kids) % 2 == 0
        out = {}
        for key, value in zip(kids[0::2], kids[1::2]):
            assert key.tag == "key"
            out[key.text or ""] = _plist_value(value)
        return out
    if node.tag == "array":
        return [_plist_value(k) for k in node]
    if node.tag == "string":
        return node.text or ""
    if node.tag == "integer":
        return int(node.text or "")
    if node.tag in ("true", "false"):
        return node.tag == "true"
    raise AssertionError(f"a plist type a settings document should not need: <{node.tag}>")


def _plist_document(text: str):
    """The ONE plist document the text is, read with an XML parser (not plistlib)."""
    root = ET.fromstring(text.strip().encode("utf-8"))
    assert root.tag == "plist" and len(root) == 1
    return _plist_value(root[0])


def _inside_profile(profile: dict) -> dict:
    """The settings a complete profile carries for Claude Code's domain."""
    (payload,) = profile["PayloadContent"]
    assert payload["PayloadType"] == "com.apple.ManagedClient.preferences"
    (domain, body), = payload["PayloadContent"].items()
    assert domain == managed_policy.MDM_DOMAIN == "com.anthropic.claudecode"
    (forced,) = body["Forced"]
    return forced["mcx_preference_settings"]


def _reg_values(text: str) -> dict[str, dict[str, str]]:
    """A .reg file's string values by key, undoing the format's own escaping (a backslash before a
    backslash or a quote). Comment lines (;) and blank lines are skipped, as regedit skips them."""
    lines = text.splitlines()
    assert lines[0] == "Windows Registry Editor Version 5.00"
    out: dict[str, dict[str, str]] = {}
    key = None
    for line in lines[1:]:
        if not line.strip() or line.startswith(";"):
            continue
        if line.startswith("["):
            assert line.endswith("]")
            key = line[1:-1]
            out[key] = {}
            continue
        m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"="((?:[^"\\]|\\.)*)"', line)
        assert m and key is not None, f"not a string value line: {line[:60]}"
        name, value = (re.sub(r"\\(.)", r"\1", g) for g in m.groups())
        out[key][name] = value
    return out


def _registry_settings(out: str) -> dict:
    values = _reg_values(out)
    (key,) = values
    assert key == "HKEY_LOCAL_MACHINE\\" + managed_policy.WINDOWS_POLICY_SUBKEY
    assert key == r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\ClaudeCode"
    (name,) = values[key]
    assert name == managed_policy.WINDOWS_POLICY_VALUE == "Settings"
    return json.loads(values[key][name])


def _settings_of(form: str, out: str) -> dict:
    if form in ("file", "server"):
        return json.loads(out)
    if form == "profile":
        return _inside_profile(_plist_document(out))
    if form == "profile-keys":
        return _plist_document(out)
    return _registry_settings(out)


# ------------------------------------------------------------------------- 2. the file form #

@posix_only
def test_file_form_is_byte_for_byte_todays(machine, capsys):
    assert _printed(capsys, "--print") == (0, FILE_STDOUT, FILE_STDERR)


@posix_only
def test_naming_the_file_form_changes_nothing(machine, capsys):
    assert _printed(capsys, "--print", "--form", "file") == (0, FILE_STDOUT, FILE_STDERR)


@posix_only
def test_codex_without_a_form_prints_what_it_printed(machine, capsys):
    code, out, err = _printed(capsys, "--print", "--agent", "codex")
    assert code == 0
    assert out == org_managed.codex_text() and err == org_managed.codex_notes() + "\n"


# ------------------------------------------------------------------------- 1. the merge key #

@pytest.mark.parametrize("form", FORMS)
def test_no_form_ever_contains_the_merge_key(machine, capsys, form):
    out, err = _form(capsys, form)
    assert MERGE_KEY.lower() not in out.lower()
    assert MERGE_KEY.lower() not in err.lower()
    assert '"merge"' not in out and '"merge"' not in err


def test_every_payload_is_built_from_a_document_with_one_key():
    """The renderers build every payload from `document()`. That function's result is the whole of
    what may be printed, and it holds one key."""
    assert list(org_managed.document(PY, SCRIPT)) == ["hooks"]


# --------------------------------------------------------- 3. every form carries the same hook #

@pytest.mark.parametrize("form", FORMS)
def test_every_form_carries_the_file_forms_settings(machine, capsys, form):
    file_out, _ = _form(capsys, "file")
    want = json.loads(file_out)
    out, _err = _form(capsys, form)
    assert _settings_of(form, out) == want
    (group,) = want["hooks"]["PreToolUse"]
    (entry,) = group["hooks"]
    # The script is named as this system spells the path the fixture gives (backslashes on
    # Windows, where this line failed on its first run there, 28 Dec 2026).
    assert PY in entry["command"] and str(Path(SCRIPT)) in entry["command"]


WINDOWS_PY = r"C:\Program Files\mcpgawk\python.exe"
WINDOWS_SCRIPT = r"C:\Program Files\mcpgawk\lib\guard_hook.py"


def _windows_document() -> dict:
    """Built here from the guard's own entry for a Windows install: backslashes and a space."""
    return {"hooks": {"PreToolUse": [{"matcher": guard.CLAUDE_MATCHER, "hooks": [
        guard.build_entry("claude", WINDOWS_PY, WINDOWS_SCRIPT, "organisation",
                          timeout=guard.HOOK_TIMEOUT_S, nested=True)]}]}}


@pytest.mark.parametrize("form", NEW_FORMS)
def test_a_windows_path_survives_every_form(form):
    want = _windows_document()
    command = want["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert WINDOWS_PY in command and WINDOWS_SCRIPT in command
    out = org_managed.form_bytes(form, WINDOWS_PY, WINDOWS_SCRIPT).decode("utf-8")
    assert _settings_of(form, out) == want


def test_a_windows_path_survives_the_file_form():
    assert json.loads(org_managed.text(WINDOWS_PY, WINDOWS_SCRIPT)) == _windows_document()


def test_profile_form_is_one_document_that_plistlib_loads(machine, capsys, tmp_path):
    out, _err = _form(capsys, "profile")
    saved = tmp_path / "guard.mobileconfig"
    saved.write_bytes(out.encode("utf-8"))
    profile = plistlib.loads(saved.read_bytes())           # the whole of standard output
    assert out.count("<?xml ") == 1 and out.count("<plist ") == 1
    assert profile["PayloadType"] == "Configuration" and profile["PayloadVersion"] == 1
    assert profile["PayloadScope"] == "System"
    assert _inside_profile(profile) == json.loads(_form(capsys, "file")[0])


def test_profile_keys_form_parses_as_plist_and_holds_the_same_hooks(machine, capsys):
    out, _err = _form(capsys, "profile-keys")
    assert plistlib.loads(out.encode("utf-8")) == json.loads(_form(capsys, "file")[0])
    # Nested settings as dictionaries, lists as arrays, a number as a number (the vendor's page).
    tags = {n.tag for n in ET.fromstring(out.strip().encode("utf-8")).iter()}
    assert {"dict", "array", "integer", "string", "key"} <= tags
    assert "data" not in tags and "date" not in tags


def test_two_profiles_share_their_identifiers_and_differ_in_their_uuids(machine, capsys):
    """A fixed identifier, so a profile pushed again takes the place of the earlier one."""
    one = _plist_document(_form(capsys, "profile")[0])
    two = _plist_document(_form(capsys, "profile")[0])
    uuids = []
    for profile in (one, two):
        (payload,) = profile["PayloadContent"]
        assert profile["PayloadIdentifier"] == "dev.gawk.mcpgawk.claudecode-guard"
        assert payload["PayloadIdentifier"] == "dev.gawk.mcpgawk.claudecode-guard.settings"
        uuids += [profile["PayloadUUID"], payload["PayloadUUID"]]
    assert len(set(uuids)) == 4
    for value in uuids:
        assert re.fullmatch(r"[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}", value)
    _out, err = _form(capsys, "profile")
    assert org_managed.PROFILE_IDENTIFIER_WORDS in err.split("\n")
    assert "dev.gawk.mcpgawk.claudecode-guard" in org_managed.PROFILE_IDENTIFIER_WORDS
    assert "has not measured" in org_managed.PROFILE_IDENTIFIER_WORDS


def test_server_form_is_the_hooks_block_only(machine, capsys):
    out, _err = _form(capsys, "server")
    doc = json.loads(out)
    assert list(doc) == ["hooks"] and list(doc["hooks"]) == ["PreToolUse"]


def test_the_registry_form_also_gives_the_json_alone_on_one_line(machine, capsys):
    """For Intune or Group Policy, which take the value and not a .reg file. It is inside a
    comment, so the whole output is still one .reg file."""
    out, _err = _form(capsys, "registry")
    comments = [ln[2:] for ln in out.splitlines() if ln.startswith("; ")]
    alone = [c for c in comments if c.startswith("{")]
    assert len(alone) == 1
    assert json.loads(alone[0]) == _registry_settings(out)


def test_the_registry_bytes_are_ascii_with_crlf_and_no_byte_order_mark():
    data = org_managed.registry_bytes(org_managed.document(PY, SCRIPT))
    assert data.startswith(b"Windows Registry Editor Version 5.00\r\n\r\n")
    assert data.isascii() and data.endswith(b"\r\n")
    assert b"\r\r" not in data
    assert data.count(b"\n") == data.count(b"\r\n")            # no bare line feed


class _FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_winreg(monkeypatch, value: str, asked: list):
    fake = types.ModuleType("winreg")
    fake.HKEY_LOCAL_MACHINE = "HKLM"

    def open_key(hive, subkey):
        asked.append((hive, subkey))
        return _FakeKey()

    def query(key, name):
        asked.append(name)
        return value, 1                                # 1 is REG_SZ

    fake.OpenKey = open_key
    fake.QueryValueEx = query
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(sys, "platform", "win32")


def test_registry_form_round_trips_through_managed_policy_reader(monkeypatch):
    """A Windows path with backslashes and a space goes through three layers: the command's own
    quoting, JSON, and the .reg format. What mcpgawk's registry reader gives back must be the
    document that went in. The comment lines in the file do not get in the way."""
    doc = _windows_document()
    text = org_managed.registry_bytes(doc).decode("ascii")
    assert sum(ln.startswith(";") for ln in text.splitlines()) == 3
    stored = _reg_values(text)[r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\ClaudeCode"]["Settings"]
    asked: list = []
    _fake_winreg(monkeypatch, stored, asked)
    assert REAL_WINDOWS_REGISTRY() == [doc]
    assert asked == [("HKLM", r"SOFTWARE\Policies\ClaudeCode"), "Settings"]


# -------------------------------------- item F, the part a unit test can do: our readers agree #
# NOT a measurement of Claude Code. It shows that what mcpgawk prints, placed where mcpgawk's own
# reader looks, is recognised by mcpgawk as carrying its hook.

def test_our_reader_finds_our_hook_in_a_plist_made_from_the_profile_keys(machine, capsys,
                                                                        monkeypatch):
    out, _err = _form(capsys, "profile-keys")
    plist = machine / "Managed Preferences" / "com.anthropic.claudecode.plist"
    plist.parent.mkdir()
    plist.write_text(out, encoding="utf-8")
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    assert managed_policy.our_hook_where() == ["device management profile"]
    placed = str(machine / "ClaudeCode" / "managed-settings.d" / org_managed.FILE_NAME)
    assert org_check.higher_source_lines(placed)[1:] == [
        org_check.HIGHER_SOURCE_HAS_HOOK.format(what=str(plist))]


def test_our_reader_finds_our_hook_in_the_registry_value(machine, capsys, monkeypatch):
    out, _err = _form(capsys, "registry")
    stored = _reg_values(out)[r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\ClaudeCode"]["Settings"]
    _fake_winreg(monkeypatch, stored, [])
    monkeypatch.setattr(managed_policy, "_windows_registry", REAL_WINDOWS_REGISTRY)
    assert managed_policy.our_hook_where() == ["device management (registry)"]


def test_our_reader_finds_our_hook_in_a_saved_copy_of_server_managed_settings(machine, capsys,
                                                                             monkeypatch):
    out, _err = _form(capsys, "server")
    cache = machine / "remote-settings.json"
    cache.write_text(out, encoding="utf-8")
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: cache)
    assert managed_policy.our_hook_where() == ["remote settings"]


# ------------------------------------------- 4. printing writes nothing and asks the network nothing #

def _tree(root: Path) -> dict[str, tuple[int, int, bytes]]:
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out[str(p)] = (st.st_mode, st.st_mtime_ns, p.read_bytes() if p.is_file() else b"")
    return out


def _run_watched(monkeypatch, argv: list[str]) -> tuple[int, list[str]]:
    """Run the real entry point with every way to write a file, start a program or reach the
    network recorded. The update check is NOT switched off: the suite's own switch is removed."""
    real_open, real_os_open = builtins.open, os.open
    seen: list[str] = []

    def watched_open(file, mode="r", *a, **k):
        if any(c in str(mode) for c in "wax+"):
            seen.append(f"open({file!r}, {mode!r})")
        return real_open(file, mode, *a, **k)

    def watched_os_open(path, flags, *a, **k):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
            seen.append(f"os.open({path!r}, {flags})")
        return real_os_open(path, flags, *a, **k)

    def refuse(name):
        def inner(*a, **k):
            seen.append(name)
            raise OSError(f"the test refused {name}")
        return inner

    real_advisory = staleness.advisory

    def advisory(*a, **k):
        seen.append("staleness.advisory")
        return real_advisory(fetch=refuse("the update check's fetch"))

    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    monkeypatch.setattr(staleness, "advisory", advisory)
    monkeypatch.setattr(builtins, "open", watched_open)
    monkeypatch.setattr(io, "open", watched_open)      # pathlib's write_text and open go here
    monkeypatch.setattr(os, "open", watched_os_open)
    for name in ("mkdir", "makedirs", "replace", "rename", "remove", "unlink", "symlink", "chmod"):
        monkeypatch.setattr(os, name, refuse(f"os.{name}"))
    monkeypatch.setattr(subprocess, "run", refuse("subprocess.run"))
    monkeypatch.setattr(subprocess, "Popen", refuse("subprocess.Popen"))
    monkeypatch.setattr(socket, "create_connection", refuse("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", refuse("socket.connect"))
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", refuse("urlopen"))
    try:
        code = cli.main(argv)
    finally:
        monkeypatch.undo()
    return code, seen


@pytest.mark.parametrize("form", FORMS)
def test_printing_writes_nothing_and_makes_no_update_check(machine, capsys, monkeypatch, form):
    before = _tree(machine)
    code, seen = _run_watched(monkeypatch, ["org", "managed-files", "--print", "--form", form])
    got = capsys.readouterr()
    assert code == 0, got.err
    assert got.out
    assert seen == []
    assert _tree(machine) == before
    assert not Path("/managed").exists()


def test_printing_codex_makes_no_update_check_either(machine, capsys, monkeypatch):
    code, seen = _run_watched(monkeypatch, ["org", "managed-files", "--print", "--agent", "codex"])
    assert code == 0 and capsys.readouterr().out and seen == []


def test_the_watch_does_see_an_update_check(machine, capsys, monkeypatch):
    """The control: the same watch around a run that is not a print does record the check, so the
    silence above is the command's and not the test's."""
    code, seen = _run_watched(monkeypatch, ["org", "managed-files"])
    assert code == 2 and "staleness.advisory" in seen


def test_the_renderers_open_no_file_and_start_no_program():
    """A constraint on the module's own text: the print builders have no way to write."""
    src = Path(org_managed.__file__).read_text(encoding="utf-8")
    for banned in ("write_text", "write_bytes", "os.open(", "subprocess", "winreg", "os.replace",
                   "mkdir(", "defaults write", "profiles install"):
        assert banned not in src, banned
    assert len(re.findall(r"\bopen\(", src)) == 0


# ------------------------------------------------------ saved to a file, by a real process #
# `mcpgawk org managed-files --print --form X > file`, as an administrator would run it: a child
# process whose standard output IS the file. The child stands in for a system-wide install (the
# every-account check would refuse this checkout) and names the install paths given to it.

RUNNER = (
    "import sys\n"
    "from mcpgawk import cli, guard, org_managed\n"
    "org_managed.every_account_problem = lambda *a: None\n"
    "sys.executable = sys.argv[1]\n"
    "script = sys.argv[2]\n"
    "guard.hook_script_path = lambda: script\n"
    "sys.exit(cli.main(sys.argv[3:]))\n")
REAL_PYTHON = sys.executable


def _saved(tmp_path: Path, form: str, python: str = PY, script: str = SCRIPT,
           **env: str) -> tuple[bytes, str]:
    home = tmp_path / "child-home"
    home.mkdir(exist_ok=True)
    target = tmp_path / f"saved-{form}"
    argv = [REAL_PYTHON, "-c", RUNNER, python, script, "org", "managed-files", "--print",
            "--form", form]
    if os.name == "posix":
        # The bytes a UTF-8 file system holds, whatever locale THIS process runs under: under C,
        # Python could not encode the accented path and the child was never started.
        argv = [a.encode("utf-8") for a in argv]
    with open(target, "wb") as out:
        done = subprocess.run(
            argv,
            stdout=out, stderr=subprocess.PIPE, timeout=120,
            env={**os.environ, "HOME": str(home), "USERPROFILE": str(home), **env})
    err = done.stderr.decode("utf-8", "replace")
    assert done.returncode == 0, err
    assert "Traceback" not in err
    return target.read_bytes(), err


def _settings_in_saved_file(form: str, data: bytes) -> dict:
    """Read the saved file with a reader that is not mcpgawk's renderer."""
    if form in ("file", "server"):
        return json.loads(data)
    if form == "profile":
        return _inside_profile(plistlib.loads(data))
    if form == "profile-keys":
        return plistlib.loads(data)
    assert b"\r\r" not in data and data.count(b"\n") == data.count(b"\r\n")
    assert not data.startswith(b"\xef\xbb\xbf") and not data.startswith(b"\xff\xfe")
    return _registry_settings(data.decode("ascii"))


@pytest.mark.parametrize("form", FORMS)
def test_every_form_saved_to_a_file_reads_back_as_the_same_settings(tmp_path, form):
    data, _err = _saved(tmp_path, form)
    assert _settings_in_saved_file(form, data) == json.loads(FILE_STDOUT) \
        or sys.platform.startswith("win")
    assert _settings_in_saved_file(form, data) == _settings_in_saved_file(
        "file", _saved(tmp_path, "file")[0])


@pytest.mark.parametrize("form", FORMS)
def test_a_windows_path_saved_to_a_file_reads_back(tmp_path, form):
    data, _err = _saved(tmp_path, form, WINDOWS_PY, WINDOWS_SCRIPT)
    got = _settings_in_saved_file(form, data)
    command = got["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert WINDOWS_PY in command and WINDOWS_SCRIPT in command


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("plutil"),
                    reason="plutil is macOS's own plist checker")
@pytest.mark.parametrize("form", ["profile", "profile-keys"])
def test_the_saved_profile_passes_macos_own_plist_check(tmp_path, form):
    data, _err = _saved(tmp_path, form)
    saved = tmp_path / ("guard.mobileconfig" if form == "profile" else "keys.plist")
    saved.write_bytes(data)
    done = subprocess.run([shutil.which("plutil"), "-lint", str(saved)], capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0 and "OK" in done.stdout, done.stdout + done.stderr


NOT_ASCII_PY = "/opt/outils-s\u00e9curit\u00e9/bin/python"
NOT_ASCII_SCRIPT = "/opt/outils-s\u00e9curit\u00e9/lib/guard_hook.py"


@pytest.mark.parametrize("form", FORMS)
def test_a_path_outside_ascii_on_an_ascii_terminal_prints_and_reads_back(tmp_path, form):
    """No traceback, and the path comes back whole. The JSON forms and the .reg text carry it as
    JSON's own escape, in plain ASCII; the plist forms are UTF-8, as their first line declares."""
    data, err = _saved(tmp_path, form, NOT_ASCII_PY, NOT_ASCII_SCRIPT,
                       PYTHONIOENCODING="ascii", PYTHONUTF8="0", LC_ALL="C", LANG="C")
    command = _settings_in_saved_file(form, data)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert NOT_ASCII_PY in command and NOT_ASCII_SCRIPT in command
    if form in ("file", "server", "registry"):
        assert data.isascii()
    else:
        assert data.startswith(b'<?xml version="1.0" encoding="UTF-8"?>')
        assert "s\u00e9curit\u00e9".encode("utf-8") in data


# ---------------------------------------------------- 5. the names are managed_policy's own #

def test_the_names_come_from_managed_policy(machine, capsys):
    assert managed_policy.MDM_DOMAIN == "com.anthropic.claudecode"
    assert managed_policy.WINDOWS_POLICY_SUBKEY == r"SOFTWARE\Policies\ClaudeCode"
    assert managed_policy.WINDOWS_POLICY_VALUE == "Settings"
    # The readers use the same names, so printer and reader cannot drift apart.
    assert "MDM_DOMAIN" in REAL_MDM_PLISTS.__code__.co_names
    assert {"WINDOWS_POLICY_SUBKEY", "WINDOWS_POLICY_VALUE"} <= set(
        REAL_WINDOWS_REGISTRY.__code__.co_names)
    src = Path(org_managed.__file__).read_text(encoding="utf-8")
    code = "\n".join(ln.split("#", 1)[0] for ln in src.splitlines())
    code = re.sub(r'"""(?:.|\n)*?"""', "", code)
    for literal in ('"com.anthropic.claudecode"', 'Policies\\\\ClaudeCode"', '"Settings"'):
        assert literal not in code, f"org_managed spells {literal} itself"
    assert org_check.WINDOWS_POLICY_KEY == "HKLM\\" + managed_policy.WINDOWS_POLICY_SUBKEY


# ------------------------------------------------------------------------------ refusals #

@pytest.mark.parametrize("form", FORMS)
def test_every_form_is_refused_when_another_account_cannot_run_the_hook(machine, capsys,
                                                                       monkeypatch, form):
    monkeypatch.setattr(org_managed, "every_account_problem",
                        lambda *_a: "its folder is closed to other accounts")
    code, out, err = _printed(capsys, "--print", "--form", form)
    assert code == 3 and out == ""
    lines = err.rstrip("\n").split("\n")
    assert "Nothing was printed." in err
    assert lines[0] == (
        "mcpgawk org managed-files: refused. The file would name this Python and hook script:"
        if form == "file" else
        f"mcpgawk org managed-files: refused. The {form} form would name this Python and hook "
        "script:")
    if sys.platform.startswith("win"):
        # Windows has no documented machine-wide install, so the fix names no command, and
        # nothing POSIX (28 Dec 2026).
        assert lines[-2:] == [
            "Fix: install mcpgawk outside any user profile, where every account can run it, then "
            "print the file from that install.",
            "mcpgawk does not yet document a machine-wide install for Windows."]
        assert "sudo" not in err and "/usr/local/bin" not in err
    else:
        # POSIX: the one command that installs for every account, then the print from it.
        assert lines[-2].startswith("  sudo -H sh -c 'umask 022 && UV_TOOL_DIR=")
        assert lines[-1] == ("  /usr/local/bin/mcpgawk org managed-files --print"
                             + ("" if form == "file" else f" --form {form}"))


def test_an_unknown_form_is_a_usage_error(machine, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["org", "managed-files", "--print", "--form", "jamf"])
    assert stop.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("argv", [["--form", "profile"], ["--check", "--form", "profile"]])
def test_a_form_without_print_prints_nothing(machine, capsys, argv):
    code, out, err = _printed(capsys, *argv)
    assert code == 2 and out == ""
    assert err == "mcpgawk org managed-files: --form goes with --print. Nothing was printed.\n"


@pytest.mark.parametrize("form", NEW_FORMS)
def test_codex_has_no_print_form_in_this_release(machine, capsys, form):
    code, out, err = _printed(capsys, "--print", "--agent", "codex", "--form", form)
    assert code == 2 and out == ""
    assert err == (f"mcpgawk org managed-files: --form {form} is for Claude Code only. For Codex, "
                   "mcpgawk prints the requirements.toml lines: mcpgawk org managed-files --print "
                   "--agent codex. Nothing was printed.\n")


def test_nothing_about_a_codex_profile_is_in_this_release():
    src = Path(org_managed.__file__).read_text(encoding="utf-8") \
        + Path(cli.__file__).read_text(encoding="utf-8")
    for gone in ("merge-into", "merge_into", "codex_profile", "CodexMerge", "b64encode"):
        assert gone not in src, gone


@pytest.mark.parametrize("form", ["profile", "profile-keys"])
def test_a_path_the_profile_cannot_carry_is_refused(machine, capsys, monkeypatch, form):
    """A plist string cannot hold a control character. Nothing is printed, not a broken profile."""
    monkeypatch.setattr(guard, "hook_script_path", lambda: Path("/opt/mcp\x07gawk/guard_hook.py"))
    code, out, err = _printed(capsys, "--print", "--form", form)
    assert code == 3 and out == ""
    assert "refused" in err and "Nothing was printed." in err


# ------------------------------------------------------------------------------ the notes #

NOT_MEASURED = "mcpgawk has not measured it on a managed machine."
START_WARNING = (
    "Try this on one machine before you send it to a fleet. Claude Code's documentation, as read "
    "on 26 Dec 2026, says Claude Code refuses to start when a profile or policy value for it is "
    "present and Claude Code cannot read it as a JSON object. mcpgawk has not measured that, or "
    "this output, on a managed machine.")


@pytest.mark.parametrize("form", ["profile", "profile-keys", "registry"])
def test_the_first_paragraph_is_the_warning_that_claude_code_may_not_start(machine, capsys, form):
    _out, err = _form(capsys, form)
    assert err.split("\n")[0] == START_WARNING


def test_the_registry_file_carries_the_warning_as_a_comment(machine, capsys):
    out, _err = _form(capsys, "registry")
    assert f"; {START_WARNING}" in out.splitlines()


@pytest.mark.parametrize("form", NEW_FORMS)
def test_every_new_form_says_it_is_not_measured_and_leaves_combining_to_the_administrator(
        machine, capsys, form):
    _out, err = _form(capsys, form)
    assert NOT_MEASURED in err
    assert "It is your administrator's decision and mcpgawk does not print that setting." in err
    assert "this install's Python and hook script" in err
    assert "Claude Code only" in err
    for banned in ("cannot be bypassed", "enforced", "\u2014", "Codex"):
        assert banned not in err


def test_the_profile_notes_say_to_add_to_the_profile_you_have(machine, capsys):
    _out, err = _form(capsys, "profile")
    assert "com.anthropic.claudecode" in err
    assert "add the hooks block to the one you have" in err
    assert "not signed" in err and "--form profile-keys" in err


def test_the_registry_notes_say_the_file_would_replace_the_value_and_what_bytes_it_is(
        machine, capsys):
    _out, err = _form(capsys, "registry")
    assert r"HKLM\SOFTWARE\Policies\ClaudeCode" in err
    assert "If the value already exists, add the hooks block to it; this file would replace it." \
        in err
    assert ("mcpgawk prints this file as plain ASCII text with CRLF line ends and no byte-order "
            "mark. mcpgawk has not measured an import of it by regedit or by reg import.") in err


def test_the_server_notes_say_mcpgawk_cannot_see_that_source(machine, capsys):
    _out, err = _form(capsys, "server")
    assert ("mcpgawk cannot see server-managed settings and cannot check that this is in place."
            in err)
    assert "approv" in err                             # the vendor's approval step is named


@pytest.mark.skipif(sys.platform == "darwin", reason="says so only off a Mac")
def test_a_profile_printed_off_a_mac_says_whose_paths_it_names(machine, capsys):
    _out, err = _form(capsys, "profile")
    assert "this machine is not a Mac" in err


@pytest.mark.skipif(sys.platform.startswith("win"), reason="says so only off Windows")
def test_a_registry_file_printed_off_windows_says_whose_paths_it_names(machine, capsys):
    _out, err = _form(capsys, "registry")
    assert "this machine does not run Windows" in err


# ------------------------------------------------------------------------------ --check #

def test_check_points_at_the_print_forms(machine):
    placed = str(machine / "ClaudeCode" / "managed-settings.d" / org_managed.FILE_NAME)
    lines = org_check.higher_source_lines(placed)
    assert lines == [f"  {org_managed.MANAGED_FILE_RANK_WORDS}", org_check.PRINT_FORMS_POINTER]
    assert org_check.PRINT_FORMS_POINTER == (
        "  To deliver the hook through a higher-ranked source instead, print it in that source's "
        "form: mcpgawk org managed-files --print --form profile (a macOS device-management "
        "profile), --form registry (the Windows policy key) or --form server (server-managed "
        "settings).")


def test_a_path_the_locale_mangled_is_written_as_its_real_text():
    """Under LC_ALL=C on Linux, Python hands back a path outside ASCII as stand-in characters, one
    per byte. Written into settings they would name a path that does not exist. This is that
    string, built by hand, so the case runs on every platform (the public CI found it on Linux)."""
    from mcpgawk import org_managed
    mangled_py = NOT_ASCII_PY.encode("utf-8").decode("ascii", "surrogateescape")
    mangled_script = NOT_ASCII_SCRIPT.encode("utf-8").decode("ascii", "surrogateescape")
    assert mangled_py != NOT_ASCII_PY
    if os.name == "nt":
        # No locale makes this string on Windows: paths come from the system as UTF-16, and
        # os.fsencode there keeps a stand-in character as itself (surrogatepass), so the bytes are
        # not the path's UTF-8. `_whole` is left alone there: a real Windows file name can hold a
        # lone surrogate, and reading it as bytes of UTF-8 would name another file. It is returned
        # as it came (first Windows run of this test, 28 Dec 2026).
        assert org_managed._whole(mangled_py) == mangled_py
    else:
        doc = org_managed.document(mangled_py, mangled_script)
        command = doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert NOT_ASCII_PY in command and NOT_ASCII_SCRIPT in command
        json.dumps(doc).encode("utf-8")                # no stand-in character is left to refuse
    assert org_managed._whole("/usr/bin/python3") == "/usr/bin/python3"
    not_utf8 = b"/opt/\xff/python".decode("ascii", "surrogateescape")
    assert org_managed._whole(not_utf8) == not_utf8    # returned as it came, never a traceback
