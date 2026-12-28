"""What an organisation's Claude Code managed settings do to OUR hook.

Claude Code's managed settings can stop user-level hooks running (`allowManagedHooksOnly`) or stop
all hooks (`disableAllHooks`). Ours is a user-level hook in ~/.claude/settings.json, so on such a
machine it is configured and never runs. Found 2026-11-21 from Claude Code's settings reference;
before this, mcpgawk reported that hook as ON.

Sources, in Claude Code's own ranking (settings docs, "How Claude Code combines managed sources"):
  1. remote settings, cached at ~/.claude/remote-settings.json (CLAUDE_CONFIG_DIR moves it)
  2. MDM: the macOS managed preferences domain com.anthropic.claudecode, or Windows HKLM
  3. the managed settings files: managed-settings.json then managed-settings.d/*.json, in order
By default the FIRST source carrying a policy key is used and the others ignored; with
`managedSourcesBehavior: "merge"` in that source, a lock takes the strictest value from any source.

We still count as running when a managed `hooks` block carries our command, or when our plugin is
installed AS THE ORGANISATION'S (see `_plugin_counts_as_organisations`): force-enabling it alone
is not enough, because its guard is a mod.

Read-only. An unreadable source is never taken as a lock: this module may only ever REMOVE a claim
of protection, so a guess in either direction would be worse than saying nothing. Limit: the
remote-settings cache is a file in the user's home.
"""
from __future__ import annotations

import json
import os
import plistlib
import sys
from pathlib import Path
from typing import Any

PLUGIN_NAME = "mcpgawk"
MARKER = "mcpgawk-guard"

#: Where a device-management policy for Claude Code lives. The readers below and the printer
#: (org_managed, `--form profile` and `--form registry`) take these names from here and nowhere else.
#: Vendor page code.claude.com/docs/en/managed-settings.md, "Where each mechanism stores the policy".
MDM_DOMAIN = "com.anthropic.claudecode"
WINDOWS_POLICY_SUBKEY = r"SOFTWARE\Policies\ClaudeCode"      # under HKEY_LOCAL_MACHINE
WINDOWS_POLICY_VALUE = "Settings"                            # one string value holding the JSON


def _system_dirs() -> list[Path]:
    if sys.platform == "darwin":
        return [Path("/Library/Application Support/ClaudeCode")]
    if sys.platform.startswith("win"):
        return [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"]
    return [Path("/etc/claude-code")]


def _mdm_plists() -> list[Path]:
    if sys.platform != "darwin":
        return []
    user = os.environ.get("USER") or ""
    base = Path("/Library/Managed Preferences")
    return [base / user / f"{MDM_DOMAIN}.plist", base / f"{MDM_DOMAIN}.plist"]


def _remote_cache() -> Path:
    root = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(root) if root else Path.home() / ".claude") / "remote-settings.json"


def _windows_registry() -> list[dict[str, Any]]:
    if not sys.platform.startswith("win"):
        return []
    try:
        import winreg                                  # type: ignore[import-not-found]
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WINDOWS_POLICY_SUBKEY) as k:
            value, _kind = winreg.QueryValueEx(k, WINDOWS_POLICY_VALUE)
        doc = json.loads(value)
        return [doc] if isinstance(doc, dict) else []
    except Exception:                                  # noqa: BLE001 - absent or unreadable
        return []


def _json(path: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _files_merged() -> dict[str, Any] | None:
    """managed-settings.json, then every managed-settings.d/*.json in name order, later wins on a
    single value (the docs' merge rule; lists and nested blocks are combined)."""
    merged: dict[str, Any] = {}
    found = False
    for d in _system_dirs():
        parts = [d / "managed-settings.json"]
        drop = d / "managed-settings.d"
        if drop.is_dir():
            parts += sorted(p for p in drop.glob("*.json") if not p.name.startswith("."))
        for p in parts:
            doc = _json(p)
            if doc is None:
                continue
            found = True
            for k, v in doc.items():
                if isinstance(v, dict) and isinstance(merged.get(k), dict):
                    merged[k] = {**merged[k], **v}
                else:
                    merged[k] = v
    return merged if found else None


def sources() -> list[tuple[str, dict[str, Any]]]:
    """(name, document) for every admin source that could be read and carries a key, ranked."""
    out: list[tuple[str, dict[str, Any]]] = []
    remote = _json(_remote_cache())
    if remote:
        out.append(("remote settings", remote))
    for p in _mdm_plists():
        try:
            doc = plistlib.loads(p.read_bytes())
        except Exception:                              # noqa: BLE001
            continue
        if isinstance(doc, dict) and doc:
            out.append(("device management profile", doc))
            break
    for doc in _windows_registry():
        if doc:
            out.append(("device management (registry)", doc))
    files = _files_merged()
    if files:
        out.append(("managed settings file", files))
    return out


def our_hook_commands() -> list[str]:
    """OUR guard hook's command strings in Claude Code's managed settings: each managed-settings
    file and drop-in on its own (Claude Code combines hook lists across them; `_files_merged` keeps
    single values only), plus the other admin sources. [] when none, or none readable."""
    return [c for _where, cmds in _our_hooks_by_source() for c in cmds]


def our_hook_where() -> list[str]:
    """Where OUR guard hook sits in Claude Code's managed settings: each file's path, or the name of
    the admin source (device management profile, remote settings) that carries it. [] when none."""
    return [where for where, cmds in _our_hooks_by_source() if cmds]


def _our_hooks_by_source() -> list[tuple[str, list[str]]]:
    from . import guard
    docs: list[tuple[str, dict[str, Any]]] = []
    for d in _system_dirs():
        parts = [d / "managed-settings.json"]
        drop = d / "managed-settings.d"
        if drop.is_dir():
            parts += sorted(q for q in drop.glob("*.json") if not q.name.startswith("."))
        docs += [(str(p), doc) for p, doc in ((p, _json(p)) for p in parts) if doc]
    docs += [(name, doc) for name, doc in sources() if name != "managed settings file"]
    return [(where, [c for c in map(guard._entry_command,
                                    guard._our_entries(doc.get("hooks") or {})) if c])
            for where, doc in docs]


def unreadable_files() -> list[str]:
    """Managed settings files that exist and this account cannot read (Claude Code, running as this
    account, cannot load them either). Never raises; a folder that cannot be listed is named."""
    out: list[str] = []
    for d in _system_dirs():
        parts = [d / "managed-settings.json"]
        drop = d / "managed-settings.d"
        try:
            if drop.is_dir():
                if not os.access(drop, os.R_OK | os.X_OK):
                    out.append(str(drop))
                parts += sorted(p for p in drop.glob("*.json") if not p.name.startswith("."))
        except OSError:
            out.append(str(drop))
        for p in parts:
            try:
                if p.exists() and not os.access(p, os.R_OK):
                    out.append(str(p))
            except OSError:
                out.append(str(p))
    return out


def _ours_in_hooks(hooks: Any) -> bool:
    return MARKER in json.dumps(hooks) if hooks else False


def _plugin_counts_as_organisations(docs: list[tuple[str, dict[str, Any]]]) -> bool:
    """Our plugin's guard is a MOD. Under allowManagedHooksOnly a mod in a force-enabled plugin loads
    only when it counts as the organisation's (Claude Code, plugins/mods/admin, "Install your
    organization's mods", read 2026-11-21). In managed settings, either:
      * remote marketplace: enabledPlugins "mcpgawk@<m>": true, the marketplace declared in
        extraKnownMarketplaces, and the id listed in prependPlugins or appendPlugins; or
      * admin directory marketplace: enabledPlugins true and extraKnownMarketplaces naming <m> as a
        directory by ABSOLUTE path (the plugin listed there by relative path, which we cannot see).
    enabledPlugins alone makes it a user's mod, which allowManagedHooksOnly keeps from loading."""
    def first(key: str) -> Any:
        return next((d[key] for _n, d in docs if key in d), None)
    enabled = first("enabledPlugins") or {}
    markets = first("extraKnownMarketplaces") or {}
    listed = set()
    for key in ("prependPlugins", "appendPlugins"):
        got = first(key)
        if isinstance(got, list):
            listed |= {str(x) for x in got}
    if not isinstance(enabled, dict) or not isinstance(markets, dict):
        return False
    for plugin_id, on in enabled.items():
        name, _, market = str(plugin_id).partition("@")
        if name != PLUGIN_NAME or on is not True or not market or market not in markets:
            continue
        src = (markets.get(market) or {}).get("source") if isinstance(markets.get(market), dict) else None
        src = src if isinstance(src, dict) else {}
        if src.get("source") == "directory":
            if str(src.get("path") or "").startswith("/") or (len(str(src.get("path") or "")) > 2
                                                              and str(src.get("path"))[1] == ":"):
                return True
        elif plugin_id in listed:
            return True
    return False


def user_hook_blocked() -> str | None:
    """Why a USER-level Claude Code hook would not run on this machine, or None."""
    docs = sources()
    if not docs:
        return None
    first_name, first = docs[0]
    merge = first.get("managedSourcesBehavior") == "merge"
    considered = docs if merge else [(first_name, first)]
    lock = next(((n, k) for n, d in considered for k in ("disableAllHooks", "allowManagedHooksOnly")
                 if d.get(k) is True), None)
    if lock is None:
        return None
    if lock[1] == "allowManagedHooksOnly" and (
            _plugin_counts_as_organisations(considered)
            or any(_ours_in_hooks(d.get("hooks")) for _n, d in considered)):
        return None
    name, key = lock
    if key == "disableAllHooks":
        return (f"your organisation's Claude Code managed settings ({name}) set disableAllHooks, so no "
                f"hook runs, mcpgawk's included. Ask your admin.")
    return (f"your organisation's Claude Code managed settings ({name}) set allowManagedHooksOnly, so "
            f"Claude Code ignores this user-level hook. Ask your admin to install the mcpgawk plugin "
            f"as the organisation's: enabledPlugins, its marketplace in extraKnownMarketplaces, and "
            f"its id in prependPlugins (see mcp.gawk.dev/docs).")


def _non_managed_disable(user_settings: Path) -> str | None:
    """`disableAllHooks` in a NON-managed file also turns our user-level hook off (Claude Code
    settings reference: scope "Any file"; only managed settings can disable MANAGED hooks). An agent
    can write that line, so it is checked like any other way the hook stops. Precedence among these
    files is local > project > user; the project is the current folder, so a `true` there is said
    as "in this project"."""
    cwd = Path.cwd()
    ranked = [(cwd / ".claude" / "settings.local.json", "this project's local Claude Code settings"),
              (cwd / ".claude" / "settings.json", "this project's Claude Code settings"),
              (user_settings, "your own Claude Code settings")]
    for path, where in ranked:
        doc = _json(path)
        if doc is not None and "disableAllHooks" in doc:
            if doc["disableAllHooks"] is True:
                return (f"{where} ({path}) set disableAllHooks, so Claude Code runs no user-level "
                        f"hook, mcpgawk's included. Remove that line to turn the check back on.")
            return None                            # a higher file set it false: hooks run
    return None


# ------------------------------------------------------------------ Codex CLI managed hooks (S6) #
# Codex reads administrator hooks from its system requirements.toml (learn.chatgpt.com/docs/
# enterprise/managed-configuration, "Locations and precedence", read 7 Dec 2026): "System
# `requirements.toml` (`/etc/codex/requirements.toml` on Unix systems, including Linux and macOS, or
# `%ProgramData%\OpenAI\Codex\requirements.toml` on Windows)". The hooks page (learn.chatgpt.com/
# docs/hooks, "Managed hooks in local Codex", read 7 Dec 2026): "Define local Codex hooks under
# `[hooks]` in `requirements.toml`. To enforce managed hooks even for users who disabled hooks
# locally, pin `[features].hooks = true`"; such hooks "can't be disabled from the user hook browser".
#
# Read here: the system file only. NOT read: the cloud requirements bundle, the legacy
# managed_config.toml and the macOS MDM key `requirements_toml_base64`, which all rank ABOVE the
# system file; so a higher layer that sets `[features].hooks = false` is not seen (stated limit).

def codex_requirements_path(windows: bool, program_data: str | None = None) -> str:
    """Codex's system requirements.toml, as text, for Windows or for macOS and Linux. The ONE
    spelling: the reader below and the printed notes (org_managed.codex_notes) both use it."""
    if windows:
        root = program_data or os.environ.get("ProgramData", r"C:\ProgramData")
        return root.rstrip("\\") + r"\OpenAI\Codex\requirements.toml"
    return "/etc/codex/requirements.toml"


def _codex_requirements_files() -> list[Path]:
    """Codex's system requirements.toml on this platform (patched by tests)."""
    return [Path(codex_requirements_path(sys.platform.startswith("win")))]


def _toml(path: Path) -> dict[str, Any] | None:
    try:
        import tomllib
    except ModuleNotFoundError:                    # Python 3.10: the tomli backport (pyproject)
        import tomli as tomllib  # type: ignore[no-redef,import-not-found]
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _codex_hooks_by_source() -> list[tuple[str, list[str], bool]]:
    """(file, OUR command strings in its [hooks], whether it pins `[features].hooks = true`)."""
    from . import guard
    out: list[tuple[str, list[str], bool]] = []
    for path in _codex_requirements_files():
        doc = _toml(path)
        if not doc:
            continue
        features = doc.get("features")
        pinned = isinstance(features, dict) and features.get("hooks") is True
        cmds = [c for c in map(guard._entry_command, guard._our_entries(doc.get("hooks") or {}))
                if c]
        out.append((str(path), cmds, pinned))
    return out


def codex_our_hook_commands() -> list[str]:
    """OUR guard hook's command strings in Codex's system requirements.toml, counted only where
    that file also pins `[features].hooks = true`: without the pin a user who turned hooks off
    locally runs none, ours included (hooks page). [] when none, or none readable."""
    return [c for _where, cmds, pinned in _codex_hooks_by_source() if pinned for c in cmds]


def codex_our_hook_where() -> list[str]:
    """The requirements.toml files that carry OUR hook with hooks pinned on. [] when none."""
    return [where for where, cmds, pinned in _codex_hooks_by_source() if cmds and pinned]
