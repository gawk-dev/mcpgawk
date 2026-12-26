"""Whether this machine holds an organisation plane's data, asked without the paid package.

25 Dec 2026, Windows laptop that hosts a plane from the Platform wheel: `mcpgawk --version` said to
upgrade from PyPI. PyPI holds only the free build, so following the line replaced the Platform build
and removed the plane. The free build then told the host that it "reports to the plane", as if it
were an ordinary laptop. Both lines needed one fact this module answers: is a plane's data here?

A plane has no default data folder and no variable names one (`--data DIR` is required on every
plane command). So there are two sources, in this order:

* the folder the person typed (`--data DIR`), when it holds the plane's database;
* the folder the paid plane last recorded when it ran `plane init` or `plane serve` (`note`), when
  that folder still holds the database. NEW on 25 Dec 2026: a small file beside the history store.
  It is absent on a plane that has not run since, and a plane started under another account
  records under that account's home, so "no record" never means "no plane".

Public code: nothing here imports gawk_platform.
"""
from __future__ import annotations

import importlib.util
import json
import os

#: The plane's database file name. The paid store owns the name (gawk_platform.plane.store.DB_FILE);
#: a private test holds the two together.
DB_FILE = "plane.db"
RECORD_NAME = "plane-host.json"


def paid_build() -> bool:
    """Whether the Platform package is installed beside this one (findable, not imported).

    A real package only: one with a file behind it. An empty `gawk_platform` folder left by a
    half-removed install is findable too (Python reads it as a namespace package, with no origin),
    and it runs nothing. A source checkout holds the real package, so it always counts as the
    Platform build."""
    try:
        spec = importlib.util.find_spec("gawk_platform")
        origin = getattr(spec, "origin", None)
        return bool(origin) and os.path.isfile(origin)
    except Exception:                              # noqa: BLE001 - cannot tell is "not known paid"
        return False


def record_path() -> str:
    from . import history
    return os.path.join(os.path.dirname(history.default_path()), RECORD_NAME)


def _holds_a_plane(folder: str) -> bool:
    return os.path.isfile(os.path.join(folder, DB_FILE))


def note(data: object) -> None:
    """The paid plane calls this when it starts from `data`. Best effort: never costs the plane."""
    try:
        path = record_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Owner only: it names a folder on this machine, and no other account needs it.
        _BINARY = getattr(os, "O_BINARY", 0)       # text mode on Windows would rewrite line ends
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps({"data": os.path.abspath(str(data))}).encode("utf-8"))
        if os.name != "nt":
            os.chmod(path, 0o600)                  # a file made before this kept its old mode
    except Exception:                              # noqa: BLE001
        pass


def typed_folder(rest: list[str] | None) -> str | None:
    """The DIR of `--data DIR` or `--data=DIR` in a command's arguments, or None."""
    rest = list(rest or [])
    for i, word in enumerate(rest):
        if word == "--data" and i + 1 < len(rest):
            return rest[i + 1]
        if word.startswith("--data="):
            return word[len("--data="):] or None
    return None


def shown(path: str) -> str:
    """A folder path as it is printed: one line, nothing a terminal would act on. The record is a
    file another program could have written, and a typed path can hold anything."""
    return "".join(c if c.isprintable() else "?" for c in path)


def data_folder(rest: list[str] | None = None) -> str | None:
    """The folder on this machine that holds a plane's database, or None when none is known."""
    try:
        typed = typed_folder(rest)
        if typed and _holds_a_plane(typed):
            return os.path.abspath(typed)
        with open(record_path(), encoding="utf-8") as f:
            recorded = json.load(f).get("data")
        if isinstance(recorded, str) and recorded and _holds_a_plane(recorded):
            return recorded
    except Exception:                              # noqa: BLE001 - unreadable is "none known"
        pass
    return None
