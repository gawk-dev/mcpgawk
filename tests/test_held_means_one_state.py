"""On screen, "held" means ONE thing: the founder's decided server state, "Held: every call is
blocked until you approve it" (hold.HELD_WORDS), and the count of servers in it ("{n} held")
(FOUNDER, 30 Nov 2026: "words that are held have to be handled better").

Every other use was a different idea wearing the same word: one call or tool stopped ("blocked"),
a count of changes waiting ("changed"), something kept on disk ("stored", "recorded"), and the
sign-in session mcpgawk keeps open after a browser sign-in ("kept open"). Fixing them one report
at a time let the next one back in, so this reads EVERY string the engine can print.

1. Python: every non-docstring string constant under src/mcpgawk and src/gawk_platform (the
   vendored engine bundle excepted) that says held/Held/HELD must be one of the allowed values
   below, in the file named, no more times than listed. f-string fragments are constants too,
   so "{n} held" written as `f"{n} held"` is caught as the fragment " held".
2. The Claude Code plugin (claude-plugin/hooks/*.ts): no code line says held once the internal
   ids (`'held'`, `held:`) are removed, and none of the old phrases is back.

A tree that is not here (the public repo has no gawk_platform and no claude-plugin) is skipped.
"""
from __future__ import annotations

import ast
import re
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PLUGIN_HOOKS = ROOT / "claude-plugin" / "hooks"

HELD = re.compile(r"\b[Hh]eld\b|\bHELD\b")

#: (file under src/, exact string value) -> how many times it may appear. Each is the decided
#: server state, its count, or an internal id that is never printed as a sentence.
ALLOWED: dict[tuple[str, str], int] = {
    ("mcpgawk/hold.py", "held"): 1,                    # hold.HELD, the state's id
    ("mcpgawk/hold.py", "Held: every call is blocked until you approve it"): 1,   # HELD_WORDS
    ("mcpgawk/hold.py", "{n} held"): 1,                # COUNT_WORDS: servers in that state
    ("mcpgawk/panel.py", "Held"): 1,                   # the tier label of that state
    ("mcpgawk/panel.py", "of them Held"): 1,           # a count of servers in that state
    ("mcpgawk/panel.py", "HELD"): 1,                   # the /next eyebrow of that state
    ("mcpgawk/panel.py", "held"): 2,                   # dict keys (the state's id)
    ("mcpgawk/history.py", "held"): 2,                 # {"kind": "held"}, a record id
    ("mcpgawk/remote_login.py", "mcpgawk-held-login"): 1,   # a thread name
}


def _docstrings(tree: ast.AST) -> set[int]:
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)) \
                and n.body and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant):
            out.add(id(n.body[0].value))
    return out


def held_strings(src: Path) -> Counter:
    """(path under src/, value) -> count, for every non-docstring str constant that says held."""
    found: Counter = Counter()
    for top in ("mcpgawk", "gawk_platform"):
        base = src / top
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.py")):
            if "_bundled" in p.parts:
                continue
            tree = ast.parse(p.read_text(encoding="utf-8"))
            doc = _docstrings(tree)
            for n in ast.walk(tree):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) \
                        and id(n) not in doc and HELD.search(n.value):
                    found[(p.relative_to(src).as_posix(), n.value)] += 1
    return found


def test_every_held_string_in_the_engine_is_the_decided_state():
    found = held_strings(SRC)
    assert found, "the scan read nothing: hold.py's own words should be found"
    extra = {k: v for k, v in found.items() if v > ALLOWED.get(k, 0)}
    assert not extra, ("on screen, held means only the decided server state; reword these "
                       "(blocked / changed / stored / recorded / kept open):\n  "
                       + "\n  ".join(f"{f}: {s[:120]!r} x{n}" for (f, s), n in sorted(extra.items())))


def test_the_allowed_state_words_are_the_founders():
    from mcpgawk import hold
    assert hold.HELD == "held"
    assert hold.HELD_WORDS == "Held: every call is blocked until you approve it"
    assert dict(hold.COUNT_WORDS)[hold.HELD] == "{n} held"


#: Phrases the plugin used for ONE tool it blocked.
TS_BANNED = ("Held by", "mcpgawk held", "is not held", "} held", "— held", "is held", "a held call")
#: Internal ids the plugin may keep: the verdict kind, its state word, a toast key.
TS_IDS = re.compile(r"""['"]held['"]|\bheld:""")


def _ts_code_lines(path: Path):
    """(line number, code) for each line that is not a comment; a trailing // comment is cut."""
    in_block = False
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if in_block:
            if "*/" in s:
                in_block = False
            continue
        if s.startswith("/*"):
            in_block = "*/" not in s
            continue
        if s.startswith("//") or s.startswith("*"):
            continue
        yield i, re.sub(r"\s//\s.*$", "", raw)


def test_the_plugin_says_blocked_for_one_tool():
    hooks = sorted(PLUGIN_HOOKS.glob("*.ts")) if PLUGIN_HOOKS.is_dir() else []
    if not hooks:
        pytest.skip("no claude-plugin/hooks here (the public repo ships no plugin)")
    bad = []
    for p in hooks:
        for i, code in _ts_code_lines(p):
            left = TS_IDS.sub("", code)
            if HELD.search(left) or any(b in code for b in TS_BANNED):
                bad.append(f"{p.relative_to(ROOT)}:{i}: {code.strip()[:140]}")
    assert not bad, "the plugin blocks one tool; it does not hold it:\n  " + "\n  ".join(bad)
