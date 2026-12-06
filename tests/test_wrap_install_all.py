"""`mcpgawk wrap --install --all`: every local server on the machine, in one command, and back.

The guard hook judges a call on the last sighting of its server. Wrapped, that sighting is the
tool list the agent itself just received, so a changed tool is caught on the first call. One
server at a time is not how a person gets there.

What is pinned here: exactly the local servers are wrapped, in every client's file; a remote
server and mcpgawk's own server are left alone AND SAID, each with its reason; nothing else in a
file moves; one bad file does not stop the rest; and `--uninstall --all` is the way back.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcpgawk import cli, configedit, wrap

LOCAL = {
    "alpha": {"command": "python3", "args": ["/x/alpha.py"], "env": {"TOKEN": "t-1"}},
    "beta": {"command": "npx", "args": ["-y", "beta-mcp"], "env": {}},
}
REMOTE = {"faraway": {"url": "https://example.test/mcp"}}
OWN = {"mcpgawk": {"command": "mcpgawk-mcp"}}
FILES = {"cursor": ".cursor/mcp.json", "claude-code": ".claude.json"}


def _machine(tmp_path, indent=2) -> dict[str, Path]:
    """Two clients, each with the two local servers, the remote one and mcpgawk's own."""
    out = {}
    for client, rel in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"mcpServers": {**LOCAL, **REMOTE, **OWN}, "other": {"k": [1, 2]}},
                                indent=indent))
        out[client] = p
    return out


def _servers(p: Path) -> dict:
    return json.loads(p.read_text())["mcpServers"]


def _all(tmp_path, **kw):
    said: list[str] = []
    res = wrap.install_all(home=str(tmp_path), log=said.append, **kw)
    return res, "\n".join(said)


def _backups(p: Path) -> list[Path]:
    return [f for f in p.parent.rglob("*") if f.is_file() and f != p and p.name in f.name]


def test_all_wraps_exactly_the_local_servers_in_every_clients_file(tmp_path):
    files = _machine(tmp_path)
    res, said = _all(tmp_path)
    assert res.code == 0, said
    for p in files.values():
        got = _servers(p)
        for name, original in LOCAL.items():
            assert got[name]["args"] == ["wrap", "--name", name, "--", original["command"],
                                         *original["args"]], "the original command, kept inside"
            assert Path(got[name]["command"]).name.lower().removesuffix(".exe") == "mcpgawk"
            assert got[name]["env"] == original["env"], "env is the server's own and stays"
        assert got["faraway"] == REMOTE["faraway"], "a remote entry is not touched"
        assert got["mcpgawk"] == OWN["mcpgawk"], "mcpgawk's own server is never wrapped"
        assert json.loads(p.read_text())["other"] == {"k": [1, 2]}
        assert _backups(p), f"no backup kept for {p.name}"
    assert res.servers("wrapped") == ["alpha", "beta"]


def test_each_server_left_alone_is_named_with_its_reason(tmp_path):
    _machine(tmp_path)
    res, said = _all(tmp_path)
    skipped = {(r.server, r.code) for r in res.results if r.state == "skipped"}
    assert skipped == {("faraway", "remote"), ("mcpgawk", "own-server")}, res.results
    assert "2 servers now launch through mcpgawk: alpha, beta." in said
    assert f"  faraway: {wrap.SKIP_WORDS['remote']}" in said
    assert f"  mcpgawk: {wrap.SKIP_WORDS['own-server']}" in said
    assert "Undo: mcpgawk wrap --uninstall --all" in said
    assert "Restart claude-code and cursor" in said


def test_a_remote_server_and_mcpgawks_own_are_decided_before_any_file_is_planned(tmp_path,
                                                                                monkeypatch):
    """install_all itself leaves them out: one row each, and the editor is never handed either.
    (configedit also refuses a remote entry. That is a second guard, not the first.)"""
    _machine(tmp_path)
    planned: list[str] = []
    real = configedit.plan_wrap

    def plan(path, server, **kw):
        planned.append(server)
        return real(path, server, **kw)

    monkeypatch.setattr(configedit, "plan_wrap", plan)
    res, _ = _all(tmp_path)
    assert sorted(set(planned)) == ["alpha", "beta"], planned
    assert [(r.server, r.code, r.path) for r in res.results if r.state == "skipped"] == \
        [("faraway", "remote", ""), ("mcpgawk", "own-server", "")]


def test_a_second_run_changes_nothing_and_says_already(tmp_path):
    files = _machine(tmp_path)
    _all(tmp_path)
    after_first = {c: p.read_text() for c, p in files.items()}
    res, said = _all(tmp_path)
    assert res.code == 0, "nothing failed, so it is not an error"
    assert {c: p.read_text() for c, p in files.items()} == after_first
    assert res.servers("wrapped") == [] and res.servers("already") == ["alpha", "beta"]
    assert "0 servers now launch through mcpgawk." in said
    assert "2 servers already did: alpha, beta." in said


def test_a_dry_run_changes_no_byte_and_keeps_no_backup(tmp_path):
    files = _machine(tmp_path)
    before = {c: p.read_bytes() for c, p in files.items()}
    res, said = _all(tmp_path, dry_run=True)
    assert res.code == 0
    assert {c: p.read_bytes() for c, p in files.items()} == before
    assert not any(_backups(p) for p in files.values())
    assert "2 servers would launch through mcpgawk: alpha, beta." in said
    assert "Nothing was changed." in said and "Undo:" not in said


@pytest.mark.parametrize("indent,exact", [(2, True), (None, False), (4, False)])
def test_uninstall_all_restores_what_was_there(tmp_path, indent, exact):
    """Byte for byte when the entry was laid out the way mcpgawk writes one (two-space indent).
    Any other layout comes back as the same JSON with the wrapped entries' own layout normalised:
    that is what the single `wrap --uninstall` does too (configedit.apply_entry)."""
    files = _machine(tmp_path, indent=indent)
    before = {c: p.read_text() for c, p in files.items()}
    _all(tmp_path)
    res, said = _all(tmp_path, undo=True)
    assert res.code == 0 and res.servers("unwrapped") == ["alpha", "beta"], said
    assert "2 servers launch directly again: alpha, beta." in said
    for c, p in files.items():
        assert json.loads(p.read_text()) == json.loads(before[c])
        assert (p.read_text() == before[c]) is exact, f"{c} indent={indent}"


def test_one_client_only(tmp_path):
    files = _machine(tmp_path)
    cursor_before = files["cursor"].read_text()
    res, _ = _all(tmp_path, client="claude-code")
    assert res.code == 0 and res.servers("wrapped") == ["alpha", "beta"]
    assert files["cursor"].read_text() == cursor_before
    assert configedit.is_wrapped(_servers(files["claude-code"])["alpha"])


def test_a_machine_wrapped_in_one_client_is_finished_by_all(tmp_path):
    """After one client's copy is wrapped, discovery sees two entries and lists the other one as
    `alpha#2`, a name that is in no file. `--all` works from each client's own name."""
    files = _machine(tmp_path)
    assert wrap.install("alpha", home=str(tmp_path), client="cursor", log=lambda *_: None) == 0
    res, said = _all(tmp_path)
    assert res.code == 0, said
    for p in files.values():
        assert all(configedit.is_wrapped(_servers(p)[n]) for n in LOCAL), p.name
    assert "#2" not in said


def test_one_config_that_cannot_be_read_does_not_stop_the_rest(tmp_path):
    files = _machine(tmp_path)
    files["cursor"].write_text('{"mcpServers": {"alpha": ')          # cut off mid-write
    broken = files["cursor"].read_text()
    res, said = _all(tmp_path)
    assert res.code == 0, said
    assert all(configedit.is_wrapped(_servers(files["claude-code"])[n]) for n in LOCAL)
    assert files["cursor"].read_text() == broken, "a file we cannot read is not written"
    assert [(r.client, r.code) for r in res.results if r.code == "unreadable"] == \
        [("cursor", "unreadable")]
    assert wrap.SKIP_WORDS["unreadable"] in said


def test_a_write_that_fails_is_an_error_and_the_others_still_happen(tmp_path, monkeypatch):
    files = _machine(tmp_path)
    real = configedit.apply_entry

    def apply(edit):
        if edit.server == "alpha" and edit.path == files["cursor"]:
            raise OSError("disk full")
        return real(edit)

    monkeypatch.setattr(configedit, "apply_entry", apply)
    res, said = _all(tmp_path)
    assert res.code == 1
    assert configedit.is_wrapped(_servers(files["cursor"])["beta"])
    assert configedit.is_wrapped(_servers(files["claude-code"])["alpha"])
    assert not configedit.is_wrapped(_servers(files["cursor"])["alpha"])
    assert "disk full" in said


def test_a_format_mcpgawk_cannot_edit_is_said_not_failed(tmp_path):
    (tmp_path / ".codex").mkdir()
    toml = tmp_path / ".codex" / "config.toml"
    toml.write_text('[mcp_servers.gamma]\ncommand = "python3"\nargs = ["/x/gamma.py"]\n')
    before = toml.read_text()
    res, said = _all(tmp_path)
    assert res.code == 0
    assert [(r.server, r.code) for r in res.results] == [("gamma", "format")], res.results
    assert toml.read_text() == before
    assert f"gamma (config.toml): {wrap.SKIP_WORDS['format']}" in said


def test_an_entry_the_editor_cannot_write_back_is_said_and_is_not_called_remote(tmp_path):
    """opencode keeps the command and its arguments in one list. Discovery reads that as a local
    server; the editor does not write that form."""
    p = tmp_path / ".cursor" / "mcp.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"mcpServers": {"listy": {"command": ["npx", "-y", "listy-mcp"]},
                                            **LOCAL}}, indent=2))
    res, said = _all(tmp_path)
    assert res.code == 0 and res.servers("wrapped") == ["alpha", "beta"]
    assert [(r.server, r.code) for r in res.results if r.state == "skipped"] == [("listy", "shape")]
    assert _servers(p)["listy"] == {"command": ["npx", "-y", "listy-mcp"]}
    assert f"listy (mcp.json): {wrap.SKIP_WORDS['shape']}" in said and "remote" not in said


def test_the_same_name_wrapped_in_one_place_and_not_another_is_finished(tmp_path):
    """One file can hold a name twice (~/.claude.json: a user entry and a project's). Wrapped in
    one and not the other used to be refused whole as "already"."""
    p = tmp_path / ".cursor" / "mcp.json"
    p.parent.mkdir(parents=True)
    wrapped = configedit.wrapped_entry(LOCAL["alpha"], "alpha", mcpgawk="/u/bin/mcpgawk")
    p.write_text(json.dumps({"mcpServers": {"alpha": wrapped},
                             "projects": {"/w": {"mcpServers": {"alpha": LOCAL["alpha"]}}}},
                            indent=2))
    edit = configedit.plan_wrap(p, "alpha", mcpgawk="/u/bin/mcpgawk")
    assert edit.ok and edit.at == ["projects//w/mcpServers/alpha"], (edit.at, edit.reason)
    assert configedit.apply_entry(edit)["changed"] == 1
    doc = json.loads(p.read_text())
    assert doc["mcpServers"]["alpha"] == wrapped, "never a wrapper around a wrapper"
    assert configedit.is_wrapped(doc["projects"]["/w"]["mcpServers"]["alpha"])


@pytest.mark.parametrize("entry,own", [
    ({"command": "mcpgawk-mcp"}, True),
    ({"command": "/u/bin/mcpgawk", "args": ["mcp"]}, True),
    ({"command": "/u/Scripts/mcpgawk-mcp.exe"}, True),
    ({"command": "uvx", "args": ["--from", "mcpgawk", "mcpgawk-mcp"]}, True),
    ({"command": "python3", "args": ["-m", "mcpgawk.mcp_server"]}, True),
    ({"command": "uvx", "args": ["mcpgawk", "mcp"]}, True),
    ({"command": "uvx", "args": ["mcpgawk@latest", "mcp"]}, True),
    ({"command": "pipx", "args": ["run", "mcpgawk==0.1.96", "mcp"]}, True),
    ({"command": "python3", "args": ["-m", "mcpgawk", "mcp"]}, True),
    ({"command": "uvx", "args": ["mcpgawk-mcp@0.1.96"]}, True),
    ({"command": "/u/Scripts/MCPGAWK.EXE", "args": ["mcp"]}, True),
    ({"command": "uvx", "args": ["mcpgawk", "wrap", "--", "python3", "a.py"]}, False),
    ({"command": "npx", "args": ["-y", "some-mcp", "--label", "mcpgawk"]}, False),
    ({"command": "/u/bin/mcpgawk", "args": ["wrap", "--name", "a", "--", "python3", "a.py"]}, False),
    ({"command": "python3", "args": ["/x/alpha.py"]}, False),
])
def test_mcpgawks_own_server_is_recognised_and_a_wrapped_entry_is_not_it(entry, own):
    assert wrap.is_own_server(entry) is own


# --------------------------------------------------------------------------- through the CLI

def _cli(monkeypatch, tmp_path, *argv):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    return cli.main(["wrap", *argv])


def test_the_command_a_person_types(tmp_path, monkeypatch, capsys):
    files = _machine(tmp_path)
    assert _cli(monkeypatch, tmp_path, "--install", "--all", "--dry-run") == 0
    assert "would launch through mcpgawk" in capsys.readouterr().out
    assert not configedit.is_wrapped(_servers(files["cursor"])["alpha"])
    assert _cli(monkeypatch, tmp_path, "--install", "--all", "--client", "cursor") == 0
    assert configedit.is_wrapped(_servers(files["cursor"])["alpha"])
    assert not configedit.is_wrapped(_servers(files["claude-code"])["alpha"])
    assert _cli(monkeypatch, tmp_path, "--uninstall", "--all") == 0
    assert _servers(files["cursor"])["alpha"] == LOCAL["alpha"]


@pytest.mark.parametrize("argv,words", [
    (["--all"], "--all goes with --install or --uninstall"),
    (["--install"], "name the server, or pass --all"),
    (["--install", "alpha", "--all"], "name one server (alpha) or pass --all, not both"),
    (["--install", "--uninstall", "--all"], "choose --install or --uninstall, not both"),
])
def test_a_half_given_command_is_refused_and_changes_nothing(tmp_path, monkeypatch, capsys,
                                                             argv, words):
    files = _machine(tmp_path)
    before = {c: p.read_text() for c, p in files.items()}
    assert _cli(monkeypatch, tmp_path, *argv) == 2
    assert words in capsys.readouterr().err
    assert {c: p.read_text() for c, p in files.items()} == before


def test_the_single_server_form_is_as_it_was(tmp_path, monkeypatch, capsys):
    files = _machine(tmp_path)
    assert _cli(monkeypatch, tmp_path, "--install", "alpha", "--client", "cursor") == 0
    assert configedit.is_wrapped(_servers(files["cursor"])["alpha"])
    assert not configedit.is_wrapped(_servers(files["cursor"])["beta"])
    assert _cli(monkeypatch, tmp_path, "--install", "faraway") == 2
    assert "header pass-through that is not built yet" in capsys.readouterr().out


# --------------------------------------------------------------------------- the launcher path

def test_off_path_the_windows_launcher_beside_python_is_found(tmp_path, monkeypatch):
    """On Windows the console script is `mcpgawk.exe`. A file named exactly `mcpgawk` is never
    there, so off PATH every Windows install was refused."""
    import shutil
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    (scripts / "python.exe").write_text("")
    exe = scripts / "mcpgawk.exe"
    exe.write_text("")
    exe.chmod(0o755)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(sys, "executable", str(scripts / "python.exe"))
    assert wrap._mcpgawk_path() == str(exe)
    exe.unlink()
    assert wrap._mcpgawk_path() is None, "nothing beside it: install refuses, as before"
    posix = scripts / "mcpgawk"
    posix.write_text("")
    posix.chmod(0o755)
    assert wrap._mcpgawk_path() == str(posix)
