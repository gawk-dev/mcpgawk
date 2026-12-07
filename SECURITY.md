# Security

mcpgawk is a **local-first** tool: your servers, approvals and call log stay on your machine. Nothing
about them is sent unless you ask for it (`mcpgawk push`, `--supply-chain`). One exception: a machine
that joined an organisation (with `mcpgawk org join`, or by itself on a laptop the organisation
manages) sends its report to the organisation's plane at join,
when you run `mcpgawk org send`, and on a check every 15 minutes (off with `MCPGAWK_NO_ORG_SEND=1`);
`mcpgawk org report --print` shows exactly what it sends. On a laptop the organisation manages,
`mcpgawk approve` sends a report too. The design and its boundaries are documented in [THREAT-MODEL.md](THREAT-MODEL.md).

## Reporting a vulnerability

If you find a security issue **in mcpgawk itself** (e.g. a way it could leak inventory, follow a redirect
with credentials, or execute untrusted content), please report it privately rather than opening a public issue:

- Open a [GitHub security advisory](../../security/advisories/new), or
- email **hello@nativerse-ventures.com** with "security" in the subject.

Please include: what you did, what you expected, what happened, and a minimal reproduction. We aim to
acknowledge within a few days, and to tell you what we found and what we will change before any fix
is announced.

## Scope

- **In scope:** inventory egress, credential handling (Server Card fetch is deliberately unauthenticated and
  does not follow redirects), the EXACT / BOUNDED / INDEX separation, and any way the tool could be made to
  act on content from a scanned server. On an organisation machine, also: anything that makes a laptop
  accept a list not signed by a key in its organisation anchor, or send its report or organisation key
  anywhere but the plane that anchor names.
- **Out of scope:** findings *about a third-party MCP server* that mcpgawk reports on. mcpgawk's signals are
  **bounded pointers for a human to review, never verdicts** — a flagged tool is not a vulnerability report.
