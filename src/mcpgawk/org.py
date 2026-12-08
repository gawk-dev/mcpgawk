"""Joining an organisation: this machine's standing choice to report to its organisation's page.

A separate path from the individual licence, on purpose (FOUNDER 2026-11-21 "organisation should be
on a separate license path completely"): its own key format, its own file, and no code shared with
`mcpgawk login`. The organisation key can only submit reports; the admin names, expires and revokes
it by its id (the middle part), which is the only part ever printed.

A machine joins only when a person on it has seen what will be sent and said yes
(design-organisation-view-v1, non-negotiable 1). This module records that choice and has no
network code; the sending is `org_send`.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

STORE_ENV = "MCPGAWK_ORG"
VERSION = 1
#: gawkorg.<key id>.<secret>. The id is what an admin sees, names and revokes.
KEY_RE = re.compile(r"^gawkorg\.([a-z0-9]{8,24})\.([A-Za-z0-9_-]{32,128})$")

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def path() -> Path:
    """`MCPGAWK_ORG`, else beside the history store (a moved store takes this with it)."""
    override = os.environ.get(STORE_ENV)
    if override:
        return Path(override)
    from . import history                          # the ONE module that knows where the store is
    return Path(os.path.dirname(os.path.abspath(history.default_path()))) / "org.json"


def key_id(key: str) -> str | None:
    m = KEY_RE.match(key or "")
    return m.group(1) if m else None


def joined() -> dict[str, Any] | None:
    try:
        doc = json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and key_id(str(doc.get("key") or "")) else None


def what_is_sent(*, tool_names: bool, hostname: bool, member: str) -> str:
    """The screen a person reads before saying yes. Kept beside the code that builds the report
    (`org_report`); `mcpgawk org report --print` shows the exact report."""
    yn = lambda b: "yes" if b else "no"              # noqa: E731
    return (
        "\n  What this machine will send to your organisation, every 15 minutes:\n"
        "    a random id for this install (not its name)\n"
        "    mcpgawk's version, the operating system, whether the approval lock is on\n"
        "    each coding agent here and whether its guard hook is on\n"
        "    each MCP server: its name, how many tools, whether it still matches its baseline\n"
        # APPROVED wording (FOUNDER 8 Dec 2026); enterprise step 3. Machines that joined before this line send
        # these names only after their person has seen UNCHECKED_NOTICE (`org status`).
        "    each MCP server an agent here is set up to use that mcpgawk has not checked: its name only\n"
        "    each change waiting for you: what kind and how many tools, not their text\n"
        # The four checks (org_ticks): FOUNDER "yes" 7 Dec 2026.
        "    four checks: is the managed hook file in place, when the guard hook last checked a\n"
        "      call from each agent, is the approved list current, when a report last arrived\n"
        f"    names of changed tools: {yn(tool_names)}\n"
        f"    this machine's hostname: {yn(hostname)}\n"
        f"    a label for you: {member or 'no'}\n"
        "\n  Never sent: tool descriptions, the text of a change, tool arguments or results,\n"
        "  environment values, credentials, file paths, your user name.\n"
        "\n  See the exact report any time:  mcpgawk org report --print\n"
        "  Stop any time:                  mcpgawk org leave\n"
    )


#: Said once to a person on a machine that joined before the report carried the four checks
#: (org_ticks); the checks are sent from the next report after it is seen (FOUNDER 2026-12-07,
#: option "a"). FOUNDER "yes" 7 Dec 2026: the wording.
CHECKS_NOTICE = ("Reports from this machine now also carry four checks: is the managed hook file in "
                 "place, when the guard hook last checked a call from each agent, is the approved "
                 "list current, when a report last arrived. They are sent from the next report on. "
                 "`mcpgawk org report --print` shows them; `mcpgawk org leave` stops all reporting.")


def sends_checks(doc: dict[str, Any] | None) -> bool:
    """Whether this joined machine's report carries the four checks: joined with the screen that
    named them, or its person has seen CHECKS_NOTICE since."""
    return isinstance(doc, dict) and doc.get("checks") is True


#: Said once to a person on a machine that joined before the join screen named the servers never
#: checked; they are sent from the next report after it is seen, exactly as CHECKS_NOTICE
#: (FOUNDER 8 Dec 2026, 1b). APPROVED wording: FOUNDER 9 Dec 2026 "ok".
UNCHECKED_NOTICE = ("Reports from this machine now also carry, by name only, the MCP servers its "
                    "agents are set up to use that mcpgawk has not checked. They are sent from the "
                    "next report on, once your organisation's page takes them. `mcpgawk org report "
                    "--print` shows them; `mcpgawk org leave` stops all reporting.")


def unchecked_notice_seen(doc: dict[str, Any] | None) -> bool:
    """Whether this machine needs no UNCHECKED_NOTICE in `org status`: joined with the screen that
    named the servers never checked, or a person here has seen the notice since."""
    return isinstance(doc, dict) and doc.get("unchecked") is True


def sends_unchecked(doc: dict[str, Any] | None) -> bool:
    """Whether this joined machine's report names the servers its agents are set up to use that
    mcpgawk never checked: joined with the screen that said so, or its person has seen
    UNCHECKED_NOTICE since (`org status`), or it was enrolled by device management. The one rule
    every sender consults (org send, the background tick, `org report --print`). The plane must
    also say it takes them (org_send.plane_accepts)."""
    if unchecked_notice_seen(doc):
        return True
    # FOUNDER 9 Dec 2026 "b": a machine enrolled through the organisation's root-owned anchor (D3)
    # rests on the admin's consent, given by deploying it, so it sends them from its next report
    # without waiting for the notice. The notice is still shown to the next person who runs
    # `org status` there. A person join (via "person") keeps waiting for the person.
    return isinstance(doc, dict) and doc.get("via") == "device-management"


def _confirm(question: str) -> bool:
    """Asked on the controlling terminal only: a piped 'y' is not a person.

    Through terminal.ask_line, the terminal every typed answer uses: on Windows the console, never
    a path (C:\\dev\\tty could be planted by any account, found 8 Dec 2026). And never text-mode
    open("/dev/tty", "r+"), which this used to be: on a real POSIX terminal that raises "not
    seekable", so the question was never shown and every join read as "no". Not through the
    approval signer's module: nothing on the sending side references it (enterprise plane rule 1)."""
    from . import terminal
    try:
        return terminal.ask_line(question).lower() in ("y", "yes")
    except OSError:
        return False


def join(key: str, *, tool_names: bool = False, hostname: bool = False, member: str = "",
         via: str = "person") -> dict[str, Any]:
    """`via` records whose consent the join rests on: "person" (they saw what is sent and said yes)
    or "device-management" (D3: the organisation enrolled a managed laptop through its root-owned
    anchor)."""
    kid = key_id(key)
    if kid is None:
        raise ValueError("that is not an organisation key (it should start with gawkorg.)")
    doc = {"v": VERSION, "key": key, "key_id": kid, "tool_names": bool(tool_names),
           "hostname": bool(hostname), "member": str(member or "")[:200],
           "joined_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "via": via if via in ("person", "device-management") else "person",
           # This join's consent screen (what_is_sent) carried the four checks, so they are sent.
           "checks": True,
           # ...and the servers never checked, by name only (what_is_sent, APPROVED line).
           "unchecked": True}
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, sort_keys=True)
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return doc


def remember(**fields: Any) -> None:
    """Add to the joined record (the machine's own token, issued by the site on first report)."""
    doc = joined()
    if doc is None:
        return
    doc.update(fields)
    p = path()
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
    os.replace(tmp, p)


def leave() -> bool:
    """Stop reporting: remove this module's one file. True if there was one."""
    p = path()
    p.with_name("org-state.json").unlink(missing_ok=True)      # what the last reply said
    if not p.exists():
        return False
    p.unlink()
    return True
