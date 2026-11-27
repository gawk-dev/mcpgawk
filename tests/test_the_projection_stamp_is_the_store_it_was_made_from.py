"""The guard projection is stamped with the store it was MADE FROM, and no later store shares it.

The hook calls its projection fresh when the store's modification time and size equal the stamp
(guard_hook._org_projection, _lookup_unlocked, the built-in check). That is one stat on the hot
path, and it is only as good as the stamp:

  - two saves inside one clock tick, at one size, carried one time and one size, so a projection
    left from the first save read fresh against the second store (the Windows clock ticks every
    few milliseconds: the class 26 weakness, found in the hook on 2026-11-25);
  - the stamp was read from the store after the rename, so another process's save landing in
    between stamped this projection with that other store.

Both are fixed in the WRITER (history._stamp_past), so the hook pays nothing.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from mcpgawk import guard_hook, history


def _store(note: str) -> dict:
    return {"servers": {}, "note": note}


def _source(path: Path) -> dict:
    return json.loads((path.parent / history.PROJECTION_NAME).read_text(encoding="utf-8"))["source"]


def _fresh(path: Path) -> bool:
    raw, why = guard_hook._org_projection(path)
    return raw is not None and why is None


def test_a_save_in_the_same_clock_tick_gets_a_later_time(tmp_path):
    """The old store is given a time ahead of the clock, so the next file's own time is not later:
    what a coarse clock does to two quick saves."""
    path = tmp_path / "history.json"
    history.save(_store("a"), str(path))
    ahead = time.time_ns() + 60_000_000_000
    os.utime(path, ns=(ahead, ahead))
    ahead = os.stat(path).st_mtime_ns                      # what the filesystem kept
    first = tmp_path / "first-projection.json"
    shutil.copy2(path.parent / history.PROJECTION_NAME, first)
    doc = json.loads(first.read_text(encoding="utf-8"))
    doc["source"] = {"mtime_ns": ahead, "size": os.stat(path).st_size}
    first.write_text(json.dumps(doc), encoding="utf-8")   # the first save's projection, as stamped

    history.save(_store("b"), str(path))                   # same size, and "the same tick"

    st = os.stat(path)
    assert st.st_size == doc["source"]["size"], "the two stores must be one size for this to bite"
    assert st.st_mtime_ns > ahead, "the second store shares the first one's time and size"
    assert _source(path) == {"mtime_ns": st.st_mtime_ns, "size": st.st_size}
    assert _fresh(path)
    shutil.copy2(first, path.parent / history.PROJECTION_NAME)
    assert not _fresh(path), "the first save's projection reads fresh against the second store"


def test_the_stamp_is_of_the_file_this_save_wrote(tmp_path, monkeypatch):
    """Another process's save lands straight after this one's rename. This save's projection must
    not be stamped with that other store."""
    path = tmp_path / "history.json"
    history.save(_store("a"), str(path))
    real_replace = os.replace

    def replace_then_someone_else_saves(src, dst):
        real_replace(src, dst)
        if str(dst) == str(path):
            other = Path(str(path) + ".other")
            other.write_text(json.dumps({"servers": {}, "note": "someone else, longer"}),
                             encoding="utf-8")
            real_replace(other, dst)

    monkeypatch.setattr(history.os, "replace", replace_then_someone_else_saves)
    history.save(_store("b"), str(path))
    monkeypatch.undo()

    assert json.loads(path.read_text(encoding="utf-8"))["note"] == "someone else, longer"
    assert not _fresh(path), "a projection of one store is stamped as another process's store"


def test_a_first_save_and_an_ordinary_save_stay_fresh(tmp_path):
    path = tmp_path / "history.json"
    history.save(_store("a"), str(path))
    st = os.stat(path)
    assert _source(path) == {"mtime_ns": st.st_mtime_ns, "size": st.st_size} and _fresh(path)
    history.save(_store("bb"), str(path))
    st = os.stat(path)
    assert _source(path) == {"mtime_ns": st.st_mtime_ns, "size": st.st_size} and _fresh(path)
