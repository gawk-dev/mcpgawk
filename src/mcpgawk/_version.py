"""This install's version: ONE resolver, for the package (`mcpgawk.__version__`, the version a
machine's report carries) and for the guard hook (the version it holds against the organisation's
minimum, `org_mode._own_version_text`). The two must be the same string, or a floor could hold every
call on a machine the plane shows as fine (review of phase 1, fix 4).

Standard library only, no relative import: the hook loads this file by path, without the package.
Nothing here reads the environment.
"""
from __future__ import annotations

UNKNOWN = "0+unknown"


def source_tree_version() -> str | None:
    """`[project] version` from a pyproject.toml above this package, or None if there isn't one."""
    from pathlib import Path
    here = Path(__file__).resolve().parent
    for root in (here.parent.parent, here.parent):      # src/mcpgawk/.. -> src/.. and src/..
        pp = root / "pyproject.toml"
        if not pp.is_file():
            continue
        try:
            raw = pp.read_text(encoding="utf-8")
        except OSError:
            return None
        try:
            import tomllib                              # 3.11+; regex fallback keeps 3.10 working
            return str(tomllib.loads(raw)["project"]["version"])
        except Exception:                               # noqa: BLE001 — never fail an import
            import re
            m = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', raw, re.M)
            return m.group(1) if m else None
    return None


def resolve(source_tree=None) -> str:
    """The version of the code that is running. `source_tree`: the source-tree reader to use (the
    package passes its own name for it, which a test may replace)."""
    # Imported INSIDE, not at module scope. The names used to be module-level and `del`d right
    # after the first call, so a second call raised NameError — a resolver that works once and is
    # broken forever after. Found by its own test, which is the only thing that ever calls it twice.
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version
    try:
        meta: str | None = _pkg_version("mcpgawk")
    except PackageNotFoundError:                        # raw source tree, no install at all
        meta = None
    try:
        src = (source_tree or source_tree_version)()
    except Exception:                                   # noqa: BLE001 — a version must never raise
        src = None
    if src:
        return src
    return meta or UNKNOWN
