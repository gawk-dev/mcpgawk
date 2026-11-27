"""The guard hook runs as a FILE, not as part of the package (guard_hook._load_sibling), so a module it
loads cannot use `from . import ...`. The spool once failed exactly this way: the error was swallowed
and every package-level test passed while the installed hook recorded nothing. The organisation
modules (org_trust, org_sign, org_guard) must load and work the way the hook will load them.
Run in a separate interpreter with no `mcpgawk` package imported.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "mcpgawk"

PROBE = r'''
import importlib.util, os, sys
src = sys.argv[1]
def load(name):
    spec = importlib.util.spec_from_file_location(f"_mcpgawk_{name}", os.path.join(src, f"{name}.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m
assert "mcpgawk" not in sys.modules
t = load("org_trust")
a = t.read_org_anchor()
print("org_trust", a.status)
s = load("org_sign")
v = s.accept_catalogue({"catalogue": {}, "sig": {}}, a, seen=None,
                       now=__import__("datetime").datetime.now(__import__("datetime").timezone.utc))
print("org_sign", v.code)
g = load("org_guard")
print("org_guard", g.decide(None, group="*", server_id="a" * 20, tool="t", seen=None).code)
assert "mcpgawk" not in sys.modules, "loading by path pulled in the package (and its 200ms import)"
'''


def test_org_trust_and_org_sign_load_and_run_by_file_path(tmp_path):
    r = subprocess.run([sys.executable, "-c", PROBE, str(SRC)], capture_output=True, text=True,
                       cwd=tmp_path, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    lines = r.stdout.split()
    assert "org_trust" in lines and "org_sign" in lines
    assert "no-anchor" in r.stdout and "no-catalogue" in r.stdout
