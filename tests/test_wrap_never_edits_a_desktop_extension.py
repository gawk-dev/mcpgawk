"""A Claude Desktop extension's manifest belongs to the extension. `mcpgawk wrap` never edits it:
an update of the extension would overwrite the edit, or the host would reject the manifest.

The extension's server is still discovered and scanned. It is left as it is, and said.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcpgawk import wrap

pytestmark = pytest.mark.skipif(sys.platform.startswith("linux"),
                                reason="Claude Desktop extensions have no Linux location")
REL = ("AppData/Roaming/Claude/Claude Extensions" if sys.platform == "win32"
       else "Library/Application Support/Claude/Claude Extensions")
MANIFEST = {"dxt_version": "0.1", "name": "files-ext", "version": "1.0.0",
            "server": {"type": "node", "entry_point": "server/index.js",
                       "mcp_config": {"command": "node", "args": ["${__dirname}/server/index.js"],
                                      "env": {"ROOT": "/x"}}}}


@pytest.fixture
def home(tmp_path):
    ext = tmp_path / REL / "files-ext"
    ext.mkdir(parents=True)
    (ext / "manifest.json").write_text(json.dumps(MANIFEST, indent=2))
    cur = tmp_path / ".cursor" / "mcp.json"
    cur.parent.mkdir()
    cur.write_text(json.dumps({"mcpServers": {"alpha": {"command": "python3", "args": ["/x/a.py"]}}},
                              indent=2))
    return tmp_path


def _manifest(home) -> Path:
    return home / REL / "files-ext" / "manifest.json"


def test_all_leaves_the_manifest_byte_for_byte_and_says_why(home):
    before = _manifest(home).read_bytes()
    said: list[str] = []
    res = wrap.install_all(home=str(home), log=said.append)
    assert res.code == 0 and res.servers("wrapped") == ["alpha"], said
    assert _manifest(home).read_bytes() == before
    assert [f.name for f in _manifest(home).parent.iterdir()] == ["manifest.json"], "no backup either"
    assert [(r.server, r.code) for r in res.results if r.state == "skipped"] == \
        [("files-ext", "extension")]
    assert f"  files-ext: {wrap.SKIP_WORDS['extension']}" in said
    assert wrap.SKIP_WORDS["extension"] == "a Desktop extension: its manifest is not edited"


def test_the_extension_is_never_handed_to_the_editor(home, monkeypatch):
    from mcpgawk import configedit
    planned: list[tuple[str, str]] = []
    real = configedit.plan_wrap
    monkeypatch.setattr(configedit, "plan_wrap",
                        lambda path, server, **kw: (planned.append((path.name, server)),
                                                    real(path, server, **kw))[1])
    wrap.install_all(home=str(home), log=lambda *_: None)
    assert planned == [("mcp.json", "alpha")]


def test_the_single_server_form_refuses_the_same_way(home):
    before = _manifest(home).read_bytes()
    said: list[str] = []
    assert wrap.install("files-ext", home=str(home), log=said.append) == 2
    assert _manifest(home).read_bytes() == before
    assert any(wrap.SKIP_WORDS["extension"] in s for s in said), said


def test_a_manifest_that_looks_like_a_client_config_is_still_not_edited(home):
    """The editor finds entries under `mcpServers` in any JSON file. A manifest that carries such
    a map (nothing forbids it) must not become editable by that accident."""
    doc = {**MANIFEST, "mcpServers": {"files-ext": MANIFEST["server"]["mcp_config"]}}
    _manifest(home).write_text(json.dumps(doc, indent=2))
    before = _manifest(home).read_bytes()
    assert wrap.install_all(home=str(home), log=lambda *_: None).code == 0
    assert wrap.install("files-ext", home=str(home), log=lambda *_: None) == 2
    assert _manifest(home).read_bytes() == before


def test_nothing_is_offered_for_a_machine_with_only_an_extension(home):
    (home / ".cursor" / "mcp.json").write_text("{}")
    assert wrap.wrappable(home=str(home)) == []
