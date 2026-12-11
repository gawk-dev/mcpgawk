"""The environment a configured MCP server is launched with when mcpgawk starts it (finding F10).

mcpgawk launches servers it has not yet judged: a scan, a sign-in, the sandbox. mcpgawk usually
runs inside a coding agent, and each launch handed the server the whole environment, so the server
could read the agent's own credentials (MEASURED 9 Dec 2026 on the founder's Windows laptop: the
stdio echo server printed CLAUDE_CODE_MESSAGING_TOKEN).

FOUNDER 9 Dec 2026 ("1"), the narrow rule: the server gets the full environment, as it does when
the agent itself launches it, EXCEPT the coding agents' own markers and credentials and mcpgawk's
own secrets. A user's exported GITHUB_TOKEN still reaches it. Its own config `env` is laid over
the top, unfiltered: anything the config sets is the server's.

The TypeScript side keeps the same lists in packages/sandbox/src/server-env.ts.
"""
from __future__ import annotations

import fnmatch
import os
from collections.abc import Mapping

#: Agent markers and credentials, matched case-insensitively against the upper-cased name.
#: GOOGLE_API_KEY / GOOGLE_GENAI_* are left: no agent was shown to set them (a user does).
AGENT_PATTERNS: tuple[str, ...] = (
    "CLAUDE*",            # CLAUDECODE, CLAUDE_CODE_ENTRYPOINT, CLAUDE_CODE_MESSAGING_TOKEN, ...
    "ANTHROPIC_*", "OPENAI_*", "CURSOR_*", "CODEX_*", "GEMINI_*", "AI_AGENT",
)

#: mcpgawk's own secrets (every env var in src/ and packages/ that carries a key, token or secret).
MCPGAWK_SECRETS: frozenset[str] = frozenset({
    "GAWK_LICENSE_KEY", "GAWK_BETA_KEY", "GAWK_GRANT_SIGNING_KEY",
    "GAWK_ANCHOR_WEBHOOK_SECRET", "GAWK_MONITOR_WEBHOOK_SECRET",
})


def withheld(name: str) -> bool:
    """True when a variable of this name must not pass from our environment to a server."""
    up = name.upper()
    return up in MCPGAWK_SECRETS or any(fnmatch.fnmatchcase(up, p) for p in AGENT_PATTERNS)


def server_env(config_env: Mapping[str, str] | None = None,
               base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment to launch a configured server with: `base` (default: this process's
    environment) without the withheld names, then the server's own `config_env` over it."""
    source = os.environ if base is None else base
    own = {str(k): str(v) for k, v in (config_env or {}).items()}
    own_upper = {k.upper() for k in own}
    out = {k: v for k, v in source.items()
           # a key the config sets in another case (Windows: `Path` vs `PATH`) is the config's
           if not withheld(k) and k.upper() not in own_upper}
    out.update(own)
    return out
