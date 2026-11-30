"""A lookup key never moves when a masker does (W19 follow-up, 30 Nov 2026).

Releases 0.1.64 to 0.1.69 stored an ad-hoc target (a URL or a command line typed at `scan --http`
or `scan --stdio`) as `adhoc_target(target)`: the alias of a named server, and the key
`<transport>:<it>` of a nameless one. A store they wrote is found again through
`history._legacy_adhoc_target`: `record` adopts the old record on the first re-scan, and
`resolve_all` falls back to it before then. That derivation went through the LIVE maskers, which
keep tightening on purpose, so the key it derived moved with them:

* W19 (0.1.95) made the display masker (`redact_urls_in_text`) mask an id-named query value and any
  16+ character id or key shape. The legacy key of `npx -y mcp-remote <url>?clientId=<id>` then read
  `clientId=***`, which no release wrote.
* `redact()` gained the mcpgawk trial-key signature (2026-11-16). 0.1.69 stored a
  `https://user:pass@host/mcp?licence=<trial key>` URL as `[REDACTED]/mcp?licence=<the key>`; the
  derivation then masked the key, and the old record was not found: a first sighting, silence.

The legacy key now comes from `released_masking`, a frozen copy of the released masking. The release
fixtures under tests/fixtures/differential hold what 0.1.68 and 0.1.69 returned on a seeded corpus,
and the derivation must reproduce every one of them byte for byte. Every value here is synthetic.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcpgawk import history, panel, redact

FIXTURES = Path(__file__).parent / "fixtures" / "differential"
VERSIONS = sorted(p.stem for p in FIXTURES.glob("[0-9]*.json"))
# The release fixtures and the corpus tool live in the platform repo only. Without them (the public
# repo) the two corpus cases are an empty parameter set, reported as skipped; every other case runs.
if VERSIONS:
    from scripts import differential_corpus as dc  # noqa: E402
SRC = Path(__file__).resolve().parents[1] / "src" / "mcpgawk"

#: A synthetic 20-character client id (letters and digits): the shape W19 masks on screen.
CLIENT_ID = "a1B2c3D4e5F6g7H8i9J0"
#: Built from parts so the repo carries no token-shaped text.
SLACK = "xox" + "b-" + "1234567890" + "-abcdefghij"
TRIAL = "gawk-" + "beta." + "acme." + "0123456789abcdef" * 2
PREFIX = "npx -y mcp-remote "

_cache: dict[str, dict] = {}


def _fixture(version: str) -> dict:
    if version not in _cache:
        raw = json.loads((FIXTURES / f"{version}.json").read_text(encoding="utf-8"))
        _cache[version] = {"inputs": dc.decode(raw["inputs"]), "results": dc.decode(raw["results"])}
    return _cache[version]


def _write_as_released(path: Path, key: str, alias: str) -> dict:
    """A store exactly as a release wrote it: one approved server under the released key and
    alias. Written with json, not `history.save`, which would re-mask it first."""
    approved = {"pin": "0123456789abcdef", "measured_at": "2026-10-01T10:00:00+00:00",
                "tools": {"read": "0123456789ab"}, "items": {"tool.read": "0123456789ab"}}
    store = {"servers": {key: {"aliases": [alias], "approved": approved,
                               "approved_via": "approve", "history": [approved]}}}
    path.write_text(json.dumps(store), encoding="utf-8")
    return approved


# --- the derivation reproduces each release, byte for byte -------------------------------------- #

@pytest.mark.parametrize("version", VERSIONS)
def test_the_legacy_key_of_an_mcp_remote_command_is_what_each_release_stored(version):
    """Every corpus URL and text as the argument of an `mcp-remote` command: the legacy key must be
    exactly what the release's masker returned for it, including the cases where the display masker
    now answers differently (the allow-list entry for redact.redact_urls_in_text)."""
    fx = _fixture(version)
    inputs = fx["inputs"]["texts"] + fx["inputs"]["urls"]
    released = fx["results"]["redact.redact_urls_in_text"]["outputs"]
    assert len(inputs) == len(released)
    got = [history._legacy_adhoc_target(PREFIX + t) for t in inputs]
    want = [PREFIX + r for r in released]
    differing = [i for i, (g, w) in enumerate(zip(got, want)) if g != w]
    assert not differing, (f"{len(differing)} legacy keys differ from what {version} stored, cases "
                           f"{differing[:20]}. First: stored={want[differing[0]]!r}\n"
                           f"derived={got[differing[0]]!r}")


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("fn_id", ["redact.redact", "redact.redact_url",
                                   "redact.redact_urls_in_text", "history.adhoc_target"])
def test_the_frozen_masking_reproduces_each_release_on_the_whole_corpus(version, fn_id):
    """Through the gate's own calling convention (`differential_corpus.compute`), so the inputs and
    the output form are the ones the release fixtures were measured with."""
    from mcpgawk import released_masking
    mod, attr = fn_id.split(".", 1)
    mods = {mod: SimpleNamespace(**{attr: getattr(released_masking, attr)}), "probe": None}
    fx = _fixture(version)
    got = json.loads(json.dumps(dc.compute(fn_id, mods, fx["inputs"], [])))
    assert got == fx["results"][fn_id]["outputs"]


#: The released form, by hand, of the shapes this defect is about. 0.1.64-0.1.69 masked a command's
#: URLs with `redact_url` alone (a parameter NAMED as a secret), and a URL target with `redact_url`
#: then `redact()`.
RELEASED = {
    f"{PREFIX}https://vendor.example/mcp?clientId={CLIENT_ID}":
        f"{PREFIX}https://vendor.example/mcp?clientId={CLIENT_ID}",
    f"{PREFIX}https://vendor.example/mcp?clientId={CLIENT_ID}&apiKey=test-key-0001&page={SLACK}":
        f"{PREFIX}https://vendor.example/mcp?clientId={CLIENT_ID}&apiKey=***&page={SLACK}",
    f"{PREFIX}https://u:pass@vendor.example/mcp?client_id={CLIENT_ID}":
        f"{PREFIX}https://u:***@vendor.example/mcp?client_id={CLIENT_ID}",
    f"https://u:pass@vendor.example/mcp?clientId={CLIENT_ID}":
        f"[REDACTED]/mcp?clientId={CLIENT_ID}",
    f"https://u:pass@a.dev/mcp?licence={TRIAL}": f"[REDACTED]/mcp?licence={TRIAL}",
    # A token in the PATH: masked on screen since 2026-11-13 (review N19), kept by every release.
    f"{PREFIX}https://a.dev/0123456789abcdef0123456789abcdef/sse":
        f"{PREFIX}https://a.dev/0123456789abcdef0123456789abcdef/sse",
}


@pytest.mark.parametrize("target,released", list(RELEASED.items()))
def test_the_legacy_derivation_keeps_what_the_release_kept(target, released):
    assert history._legacy_adhoc_target(target) == released


# --- the class: a masker that tightens cannot reach the key ------------------------------------- #

def test_no_change_to_a_live_masker_moves_the_legacy_key(monkeypatch):
    """Display may keep tightening; a key must not move. Every live masker is replaced by one that
    masks everything, and the legacy keys stay exactly as released."""
    def everything(text):
        return None if text is None else "MASKED"

    for name in ("redact", "redact_url", "redact_urls_in_text", "redact_url_for_display",
                 "redact_ident"):
        monkeypatch.setattr(redact, name, everything)
    monkeypatch.setattr(redact, "_ALL", redact._ALL + [re.compile(r"[a-z]{3,}")])
    for target, released in RELEASED.items():
        assert history._legacy_adhoc_target(target) == released, target


def test_the_frozen_masking_imports_nothing_that_can_change():
    """Standard library only: an import of `redact`, `secret_corpus` or any other module of this
    package would let a change there move the key again."""
    tree = ast.parse((SRC / "released_masking.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "urllib"}, imported


# --- the upgrade: a store written by 0.1.69 is still found -------------------------------------- #

def test_a_0169_store_with_a_client_id_command_alias_is_found(tmp_path):
    """The shape W19 broke. The release kept the client id in the alias (its parameter name is not
    a secret name) and masked the apiKey; a Slack token under an ordinary name it kept whole.
    `resolve_all` on the store as written must find it through the fallback alone; after
    `history.load`, which re-masks every stored alias, it is found as well."""
    cmd = f"{PREFIX}https://vendor.example/mcp?clientId={CLIENT_ID}&apiKey=test-key-0001&page={SLACK}"
    old_alias = RELEASED[cmd]
    old_key = f"stdio:{old_alias}"
    path = tmp_path / "history.json"
    _write_as_released(path, old_key, old_alias)

    as_written = json.loads(path.read_text(encoding="utf-8"))
    assert history.resolve_all(as_written, cmd) == [old_key]
    assert history._legacy_adhoc_keys(f"stdio:{history.adhoc_target(cmd)}", cmd) == (old_key,)

    loaded = history.load(str(path))
    found = history.resolve_all(loaded, cmd)
    assert len(found) == 1 and CLIENT_ID in found[0], found


def test_a_0169_store_with_a_trial_key_behind_user_info_is_adopted_on_the_next_scan(tmp_path):
    """The end-to-end orphan: the stored key lost its host, so the load-time re-mask cannot rebuild
    it, and only the released derivation finds it. The re-scan adopts the approved record under the
    current key, and the trial key leaves the store with the old one."""
    url = f"https://u:pass@a.dev/mcp?licence={TRIAL}"
    old_alias = RELEASED[url]
    old_key = f"http:{old_alias}"
    path = tmp_path / "history.json"
    approved = _write_as_released(path, old_key, old_alias)

    assert history.resolve_all(history.load(str(path)), url) == [old_key]

    new_key = f"http:{history.adhoc_target(url)}"
    rec = {"pin": "0123456789abcdef", "measured_at": "2026-12-01T10:00:00+00:00",
           "tools": {"read": "0123456789ab"}, "items": {"tool.read": "0123456789ab"}}
    base = history.record(new_key, rec, path=str(path), alias=url)
    assert base is not None and base["pin"] == approved["pin"], \
        "the approved baseline must carry over, not start again as a first sighting"
    servers = history.load(str(path))["servers"]
    assert set(servers) == {new_key}
    assert TRIAL not in path.read_text(encoding="utf-8")


# --- the screen still masks what the key keeps -------------------------------------------------- #

def test_the_display_masker_still_masks_the_client_id_on_screen():
    url = f"https://vendor.example/mcp?clientId={CLIENT_ID}"
    cmd = PREFIX + url
    assert redact.redact_url_for_display(url) == "https://vendor.example/mcp?clientId=***"
    assert redact.redact_urls_in_text(cmd) == f"{PREFIX}https://vendor.example/mcp?clientId=***"
    # The stored alias keeps it (it is an identity), and every surface shows it masked.
    alias = history.adhoc_target(cmd)
    assert CLIENT_ID in alias
    assert CLIENT_ID not in panel.shown(alias) and "clientId=***" in panel.shown(alias)
    assert CLIENT_ID not in panel.shown(f"stdio:{alias}")
