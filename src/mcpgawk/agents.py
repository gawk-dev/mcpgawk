"""Agent adapters — where each coding agent lets us inspect an MCP call before it runs.

WHY THIS FILE. `mcpgawk status` on the author's machine reported Claude Code covered and SIX other
agents — Cursor, Codex, Gemini CLI, Kiro, Claude Desktop, Windsurf — as "no hook point", reachable
with no check at all. That was true only of our implementation, not of the agents: five of the
seven expose a pre-execution hook. The gap was ours.

THE SHAPE, per the architecture note: an adapter is CONFIG + PAYLOAD + VERDICT, and nothing else.
The decision itself stays in `guard_hook.decide`, which every adapter calls. Adding an agent must
never mean adding a second opinion about whether a call is safe — that is the drift this codebase
has paid for repeatedly (five readers of history.json, two source/sink classifiers, two copies of
the session predicates).

WHAT DIFFERS BETWEEN AGENTS, and why each field below exists:

* **the event name** — `PreToolUse` (Claude Code, Codex), `beforeMCPExecution` (Cursor),
  `pre_mcp_tool_use` (Windsurf), `BeforeTool` (Gemini CLI). No two agree.
* **the payload** — all provide a tool name and its arguments, under different keys.
* **the deny signal** — Claude Code and Codex take a JSON `permissionDecision`; Cursor takes
  `{"permission": "deny"}`; Gemini takes `{"decision": "deny"}`. **Exit code 2 is the one signal
  every hook-capable agent in this set understands**, so it is emitted alongside the JSON as a
  belt-and-braces deny.
* **the failure default** — and this one is a security property, not a detail. **Cursor allows the
  call when a hook errors unless `failClosed: true` is set.** A naive port would therefore install
  something that looks like protection and silently isn't, which is the exact failure `status`
  exists to prevent. Every Cursor install written here sets it.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class AgentAdapter:
    """One interception point. `key` matches the client ids `discover` attributes servers to, so
    `status` can line coverage up against the fleet it already found."""
    key: str
    label: str
    config: Path
    #: The hook format flag passed to the hook script, so ONE script serves every agent.
    fmt: str
    #: Reads (tool_name, arguments) out of this agent's event payload.
    parse: Callable[[dict], tuple[str | None, dict]]
    #: Builds this agent's own "deny" response from our reason string.
    deny: Callable[[str], dict]
    #: The agent's own command, where a person can have it installed before its configuration
    #: folder exists. Claude Code creates ~/.claude on its first run, not when it is installed, so
    #: a bare `mcpgawk` typed before that first run found no agent and installed no hook
    #: (MEASURED 2026-12-23, bare container, Claude Code 2.1.357). Claude Code only so far: it is
    #: the one agent this was measured on.
    binary: str | None = None


# --------------------------------------------------------------------------------------------- #
# payload readers — each one documented against the agent's published shape
# --------------------------------------------------------------------------------------------- #

def _parse_claude(event: dict) -> tuple[str | None, dict]:
    """Claude Code PreToolUse: {"tool_name": "mcp__srv__tool", "tool_input": {...}}."""
    name = event.get("tool_name")
    args = event.get("tool_input")
    return (name if isinstance(name, str) else None), (args if isinstance(args, dict) else {})


#: The server a Cursor MCP call is charged to when its event names none (W1 class F). Never approved.
UNATTRIBUTED_SERVER = "(no server named)"


def _parse_cursor(event: dict) -> tuple[str | None, dict]:
    """Cursor beforeMCPExecution: tool_name plus `tool_input` — which Cursor documents as the
    params **as a JSON string**, not an object. Decoded here rather than in the decision core, so
    the core keeps one input shape."""
    import json

    name = event.get("tool_name")
    raw = event.get("tool_input")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = {}
    args = raw if isinstance(raw, dict) else {}
    if not isinstance(name, str) or not name:
        return None, args
    # THE SERVER COMES SEPARATELY (cursor.com/docs/agent/hooks, read 2026-11-24): `tool_name` is
    # the tool, `mcp_server_name` the server's key in mcp.json, and the docs say to match on it.
    # Reading `tool_name` alone made every bare-named call "not MCP": a changed server passed
    # silently on every machine mode (W1 class F, audit row 8). Composed as Windsurf's is.
    if name.startswith("mcp__"):
        return name, args
    server = event.get("mcp_server_name")
    if isinstance(server, str) and server:
        return f"mcp__{server}__{name}", args
    # beforeMCPExecution fires for MCP calls only, so a bare name with no server is an MCP call we
    # cannot attribute. Cursor's docs: treat a missing `mcp_server_name` as a deny. A server name no
    # config can hold (Cursor's keys are JSON strings, never this) reaches the decision, which holds
    # a server nobody approved on every machine mode.
    if event.get("hook_event_name", "beforeMCPExecution") == "beforeMCPExecution":
        return f"mcp__{UNATTRIBUTED_SERVER}__{name}", args
    return name, args


def _parse_codex(event: dict) -> tuple[str | None, dict]:
    """Codex PreToolUse: {"tool_name": ..., "tool_input": {...}, "session_id", "cwd", "turn_id"}.
    Same shape as Claude Code for the fields we read."""
    return _parse_claude(event)


def _parse_kimi(event: dict) -> tuple[str | None, dict]:
    """Kimi CLI hooks (Beta): 13 lifecycle events modelled on Claude Code's, including
    `PreToolUse` with the same tool_name/tool_input payload for the fields we read
    (docs/roadmap-agent-coverage-2026-07-28.md)."""
    return _parse_claude(event)


def _parse_windsurf(event: dict) -> tuple[str | None, dict]:
    """Windsurf `pre_mcp_tool_use` — the only agent in this set that shares NO field with the
    others. Its payload nests everything under `tool_info` and names the parts differently:

        {"agent_action_name": "pre_mcp_tool_use",
         "tool_info": {"mcp_server_name": "github",
                       "mcp_tool_name": "create_issue",
                       "mcp_tool_arguments": {...}}}

    Verified against docs.devin.ai/desktop/cascade/hooks, not inferred. This adapter originally
    reused the Claude parser, which reads a top-level `tool_name` that does not exist here — so
    every Windsurf call parsed as "not an MCP tool", was never judged, was never even logged, and
    the hook exited 0. It installed cleanly and `status` reported Windsurf as COVERED while
    checking nothing, which is worse than having no adapter at all.

    Windsurf also supplies the server SEPARATELY and the tool name BARE (`create_issue`, not
    `mcp__github__create_issue`), so the canonical name is composed here. Composing is safe: both
    halves come from the agent, and `parse_mcp_tool_name` splits on the first `__` after the
    prefix, so a tool name containing `__` survives while a server name containing one would not —
    the same constraint every other client's own joining convention already imposes.
    """
    info = event.get("tool_info")
    if not isinstance(info, dict):
        return None, {}
    server, tool = info.get("mcp_server_name"), info.get("mcp_tool_name")
    if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
        return None, {}
    args = info.get("mcp_tool_arguments")
    return f"mcp__{server}__{tool}", (args if isinstance(args, dict) else {})


def _parse_gemini(event: dict) -> tuple[str | None, dict]:
    """Gemini CLI `BeforeTool`: `tool_name` + `tool_input` (a real object, unlike Cursor's
    string), alongside `mcp_context`/`original_request_name`/`session_id`/`cwd`, which we do not
    need (docs/roadmap-agent-coverage-2026-07-28.md)."""
    return _parse_claude(event)


# --------------------------------------------------------------------------------------------- #
# verdict writers
# --------------------------------------------------------------------------------------------- #

def _deny_claude(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _deny_cursor(reason: str) -> dict:
    """Cursor expects {"permission": "allow"|"ask"|"deny"}, with snake_case message keys
    (`user_message` / `agent_message`) — confirmed against cursor.com/docs/agent/hooks, not
    inferred from the Claude Code shape."""
    return {"permission": "deny", "user_message": reason, "agent_message": reason}


def _deny_codex(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _deny_kimi(reason: str) -> dict:
    """Kimi blocks on EXIT CODE 2 (see guard_hook.DENY_BY_EXIT); the JSON is emitted alongside in
    the Claude-compatible shape its hook system is modelled on, so the reason reaches any log."""
    return _deny_claude(reason)


def _deny_gemini(reason: str) -> dict:
    """Gemini CLI's documented verdict: `{"decision": "deny", "reason": ...}` — its own shape, not
    Claude's. Exit 2 also denies, and we emit both (belt and braces, like Cursor)."""
    return {"decision": "deny", "reason": reason}


def _deny_windsurf(reason: str) -> dict:
    """Windsurf's only documented deny channel is EXIT CODE 2 (guard_hook.DENY_BY_EXIT); the JSON
    is informational — the reason a human or log reads, not the verdict mechanism."""
    return {"decision": "deny", "reason": reason}


def _home() -> Path:
    """Path.home(), or `~` unexpanded when no home can be determined. The guard hook loads this
    module, and nothing it loads may raise at import (W1 class C, Windows CI 2026-11-23): the hook
    decides a missing home itself (held), and these paths are the installer's, never a verdict's."""
    try:
        return Path.home()
    except Exception:                              # noqa: BLE001 - see the docstring
        return Path("~")


ADAPTERS: dict[str, AgentAdapter] = {
    "claude-code": AgentAdapter(
        key="claude-code", label="Claude Code",
        config=_home() / ".claude" / "settings.json",
        fmt="claude", parse=_parse_claude, deny=_deny_claude, binary="claude"),
    "cursor": AgentAdapter(
        key="cursor", label="Cursor",
        config=_home() / ".cursor" / "hooks.json",
        fmt="cursor", parse=_parse_cursor, deny=_deny_cursor),
    "codex": AgentAdapter(
        key="codex", label="Codex",
        config=_home() / ".codex" / "hooks.json",
        fmt="codex", parse=_parse_codex, deny=_deny_codex),
    "kimi": AgentAdapter(
        key="kimi", label="Kimi CLI",
        # The only TOML hook config so far — [[hooks]] tables in the main config file, not a
        # dedicated hooks.json. guard.py has a dedicated text-preserving writer for it.
        config=_home() / ".kimi" / "config.toml",
        fmt="kimi", parse=_parse_kimi, deny=_deny_kimi),
    "gemini-cli": AgentAdapter(
        key="gemini-cli", label="Gemini CLI",
        # Hooks live in the same settings.json discover already reads servers from; the event is
        # BeforeTool (not PreToolUse) — see guard._gemini_install.
        config=_home() / ".gemini" / "settings.json",
        fmt="gemini", parse=_parse_gemini, deny=_deny_gemini),
    "windsurf": AgentAdapter(
        key="windsurf", label="Windsurf",
        # USER-level hooks only. The root-protected system level (/Library/... , /etc/windsurf)
        # is deliberately out of v1 scope — an enterprise concern, sequenced after the solo
        # journey (docs/enterprise-sso-rbac-2026-07-27.md).
        config=_home() / ".codeium" / "windsurf" / "hooks.json",
        fmt="windsurf", parse=_parse_windsurf, deny=_deny_windsurf),
}

def installed_here(adapter: AgentAdapter) -> bool:
    """Is this agent on this machine, for the purpose of giving it a hook because a PERSON asked
    (bare `mcpgawk`)? Yes when its configuration folder exists, or when its command is on the PATH
    and it has simply not been run yet. The second case writes the folder before the agent does;
    `mcpgawk guard install` has always done the same.

    NOT used by the paths that only report or put a hook back (hook_watch, org_report, org_ticks,
    guard uninstall): after the front door has run the folder exists, and before it there is no
    hook to report, remove or put back."""
    try:
        if adapter.config.parent.is_dir():
            return True
    except OSError:
        pass
    return bool(adapter.binary) and _on_path(adapter.binary)


def _on_path(command: str) -> bool:
    """Its own function so the test suite can answer for the machine (tests/public_conftest.py):
    a test must not pass or fail by whether the developer has Claude Code installed."""
    import shutil
    try:
        return shutil.which(command) is not None
    except Exception:                              # noqa: BLE001 - a broken PATH is "not found"
        return False


#: Agents with MCP support but NO documented pre-execution interception point. Listed so `status`
#: can say why they are uncovered instead of leaving a silent hole: VS Code exposes no API that can
#: block a tool call (only declarative auto-approve settings), and Claude Desktop offers a static
#: MDM-pushed allow/deny policy with no visibility into arguments. Both need the proxy path.
NO_HOOK_POINT = {
    # ONE REGISTER (X18, 2026-11-27): the two reasons read "exposes no API … needs the proxy"
    # and "has no lifecycle hooks — needs the proxy" beside /next's "only a gateway".
    "vscode": "VS Code has no hook point that can block a tool call",
    "claude-desktop": "Claude Desktop has no hook point that can block a tool call",
}


def adapter_for(key: str) -> AgentAdapter | None:
    return ADAPTERS.get(key)


def parse_event(fmt: str, event: dict) -> tuple[str | None, dict]:
    for adapter in ADAPTERS.values():
        if adapter.fmt == fmt:
            return adapter.parse(event)
    return _parse_claude(event)


def deny_payload(fmt: str, reason: str, person: str | None = None) -> dict:
    """This agent's deny for `reason`. `person` is text for the PERSON ONLY (W1 class G, FOUNDER
    2026-11-22): it may name an approval command, so it goes only into a field the agent does not
    read. Cursor has one (`user_message`, beside `agent_message`); Claude Code's `systemMessage` is
    added by guard_hook._deny. Every other format has none, and `person` is dropped."""
    for adapter in ADAPTERS.values():
        if adapter.fmt == fmt:
            payload = adapter.deny(reason)
            break
    else:
        payload = _deny_claude(reason)
    if person and fmt == "cursor":
        payload["user_message"] = person
    return payload
