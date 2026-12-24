"""mcpgawk — local-first MCP measurement.

gawk at an MCP server before you trust it: measure what it costs and exposes,
without the server's inventory ever leaving your machine.

Pipeline: Observe (probe) -> Bound (measure) -> Attest (label).
"""
from .probe import ServerSnapshot, probe_stdio, probe_http, probe_sse, probe_url
from .measure import Measurement, measure
from .label import build_label

# Single source of truth: the version is whatever the installed package metadata says (which comes
# from `[project] version` in pyproject.toml at build time). No hand-maintained literal to go stale
# — the prior `__version__ = "0.1.0"` disagreed with the published 0.1.3 and with pyproject. In a
# raw source tree with no install at all, metadata is absent; report an honest non-version sentinel
# rather than assert a number that could be wrong.
# METADATA DESCRIBES THE INSTALLED DISTRIBUTION, NOT THE CODE THAT WAS IMPORTED. Those are the
# same thing right up until they are not: with this repo's `src/` ahead of an older install on
# sys.path, `python -m mcpgawk --version` printed "0.1.34 — OUT OF DATE" while executing 0.1.40
# (measured 2026-09-09). Every word of that was wrong, and it is the one banner a person reads to
# find out what they are running. An editable install fails the same way the moment pyproject is
# bumped, because its recorded version is fixed at install time.
#
# So: if a pyproject.toml sits above this package, we are running from a source tree and IT is the
# truth. Otherwise metadata is. Installed users pay one `is_file()` check and nothing else.


from . import _version  # noqa: E402 - the one resolver, shared with the guard hook (it loads the file by path)

_source_tree_version = _version.source_tree_version


def _resolve_version() -> str:
    return _version.resolve(lambda: _source_tree_version())


__version__ = _resolve_version()
__all__ = [
    "ServerSnapshot", "probe_stdio", "probe_http", "probe_sse", "probe_url",
    "Measurement", "measure", "build_label", "__version__",
]
