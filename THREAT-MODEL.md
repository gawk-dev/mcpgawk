# mcpgawk — what it checks, and what it does *not* claim

mcpgawk measures an MCP server's **cost** and **trust surface** locally, before you connect it to a
model. This document states exactly what it reports, how confident each signal is, and its limits —
because a security tool that overstates itself is worse than none.

## The three confidence tiers (kept separate in code and output)

| Tier | What | Trust it as |
|---|---|---|
| **EXACT** | structural capability facts (write/mutating verb, exfil-capable param, declared annotations), and the integrity pin (a hash of the tool set) | facts |
| **INDEX** | token cost at connect, via a **named** tokenizer (cl100k) | a *comparable ranking*, not an absolute Claude count |
| **BOUNDED** | heuristic signals (injection-shaped descriptions, cross-server name shadowing, server-card under-declaration) | *pointers for a human to review* — never verdicts |

EXACT facts, the INDEX, and BOUNDED signals never mix. mcpgawk never emits a risk "score" or declares a
server "insecure."

## What each signal means
- **Cost index** — how many tokens a tool's definition adds to your context at connect. High totals are
  a real, measurable tax (and degrade tool selection). It's an *index* because the exact count depends
  on the model's tokenizer, which isn't public; cl100k is a fair relative proxy.
- **Capability facts** — whether a tool can mutate state or reach the network (a URL/fetch parameter),
  and what safety annotations (`readOnlyHint`/`destructiveHint`) it declares. Facts, not judgements.
- **Integrity pin** — a hash of the server's tool names + descriptions. With `--track`, a changed pin
  means the server silently rewrote its tools since you last trusted it (a rug-pull).
- **Bounded signals** — precise, low-false-positive pointers: descriptions that contain instructions
  aimed at the *model* rather than the caller (tool poisoning), a tool name exposed by more than one
  connected server (shadowing), or a public Server Card that hides tools the server actually exposes.

## Privacy / egress model
Your servers, approvals and call log stay on your machine. Nothing about them is sent unless you ask
for it (`mcpgawk push`, `--supply-chain`). Every network connection mcpgawk makes: the protocol client
talking to the **server you point it at**; an anonymous PyPI version check about once a day (off with
`MCPGAWK_NO_UPDATE_CHECK=1`); and, only when you run them, `--supply-chain` package-registry lookups
(npm / PyPI), `install-node` (downloads Node from nodejs.org), `login` (sends your key to
mcp.gawk.dev; a paid key is checked with Lemon Squeezy) and `push` (sends a scan report to your
hosted fleet view). On a machine that joined an organisation with `mcpgawk org join` (a laptop whose
organisation anchor carries an enrolment key joins by itself), its report goes
to the organisation's plane: at join, when you run `mcpgawk org send`, and on the 15-minute background
check (off with `MCPGAWK_NO_ORG_SEND=1`). `mcpgawk org report --print` shows exactly what it sends. On
a laptop the organisation manages, `mcpgawk approve` sends a report too, and an approver's `org sign`
and `org machines` also talk to that plane. The measurement layers import no network library — they cannot exfiltrate what they saw by construction
(enforced by a test). Public Server Card discovery is fetched with **no auth headers and no
redirect-following**, so a discovery endpoint can never capture your credentials.

## Beyond the scan — what else is in the trust boundary

The sections above describe `scan`, which reads what a server claims. Three other capabilities
change what is being trusted, so each states its own limit here.

### `verify` — behaviour, observed
Runs the server in a sandbox and reports what it did: data exfiltration, SSRF, tool poisoning,
secret leaks. A finding is reproduced in a fresh sandbox before it is reported. **Safe mode is the
default**: only tools provably read-only are driven, and every tool it skips is named as skipped —
never counted as clean. Egress is watched through a proxy; `--isolate` adds a stricter pass on top
rather than replacing it.

### `guard` — the call, checked before it runs
A single pre-execution hook checks every MCP tool call against the surface you approved, locally,
before the call reaches the server. **It works on 6 of the 21 supported clients** — the others
expose no hook point, and are named rather than silently omitted. A client with no hook point is
not protected in place; route it through the gateway instead.

### `enforce` — the gateway
One endpoint in front of the fleet. Each caller gets its own key, so a blocked call has a name
against it. Scope enforcement is **deny-by-default**. Both the call and the response are evaluated.
Whether an evaluator error fails open or closed is **explicit and set by your config** — it is not
guessed.

### `monitor` — after you approved it
Re-checks approved servers on a schedule and raises an alert when a surface moves. This is the
post-approval drift case: a server you already trusted changing later.

## The organisation plane

On a laptop an organisation manages, the security team decides which servers and tool surfaces are
approved, not the person at the keyboard. This section applies only where device management has put
an organisation anchor on the machine; on a personal machine the guard hook loads none of it.

### What is protected
- **The approved list**: which server, with which tool surface, may be called by which group of
  machines.
- **The approvers' private keys**, which sign that list.
- **The organisation key** on each joined machine, which can only submit reports.
- **Each machine's report**: agents, hook state, servers and whether each still matches. Never tool
  description text, arguments, environment values, credentials, file paths or the user's name
  (`src/mcpgawk/org_report.py`).

### Trust boundaries
- **The organisation anchor.** `org-anchor.json` sits in a root-owned folder (`/Library/Application
  Support/mcpgawk` on macOS, `/etc/mcpgawk` on Linux, `%ProgramData%\mcpgawk` on Windows), written by
  device management. It names the organisation, lists the approvers' public keys with validity dates,
  and gives the plane's address. A file not owned by root, or writable by group or others, or in a
  folder that is, is untrusted and every call is held (`src/mcpgawk/org_trust.py`,
  `src/mcpgawk/approval_lock.py` `ownership_problems`).
- **Approver keys.** Created and kept on each approver's own machine, encrypted with their
  passphrase. The plane gets signatures, never a private key (`src/mcpgawk/org_approver.py`).
- **The signed list.** A laptop accepts a list only when it names the anchor's organisation, is
  signed by a key the anchor lists and that was valid when the list was issued and is valid now, has
  not expired (at most 90 days), and has a higher version than the one held. The hook re-checks the
  stored list on every call, with 14 days' grace after expiry (`src/mcpgawk/org_sign.py`,
  `src/mcpgawk/org_catalogue.py`).
- **Machine to plane.** On a managed laptop the one module that talks to the plane is
  `src/mcpgawk/org_send.py`. It sends to
  the address in the root-owned anchor, with no environment override; the address must be `https://`
  (plain `http://` only on loopback); a redirect is refused rather than followed with the key. Nothing
  in the plane's reply changes what the laptop allows except a list that verifies against the anchor.
  The plane is never trusted for a list's content.
- **Approver to plane.** Every approver call is signed with the approver's key and checked against
  the organisation's public keys; there is no admin token (`src/mcpgawk/org_plane.py`).
- **Managed settings.** `mcpgawk org managed-files --print` prints the Claude Code managed-settings
  drop-in that carries the guard hook. In managed settings, a user's `disableAllHooks` does not turn
  it off (`src/mcpgawk/org_managed.py`). An administrator places the file; mcpgawk never writes to
  the system folder. `--print --agent codex` prints the same hook for OpenAI Codex's
  `requirements.toml`, which Codex runs as an always-on managed hook. `mcpgawk org managed-files
  --check` runs the command in the placed file and shows whether it blocks; `mcpgawk org status` shows,
  separately, whether the file is there, whether the hook has checked a real call since, whether the
  approved list is current and whether the last report reached the organisation. Neither proves that
  the agent will keep loading the file: an administrator can still remove it.

### What the code does about it
- **A changed server.** The laptop allows a tool only when its fingerprint here (description,
  input schema, annotations) equals the one the organisation approved for this machine's group.
  Anything else is held, per tool, and the server's other approved tools keep working
  (`src/mcpgawk/org_guard.py`, `src/mcpgawk/org_mode.py`).
- **No list, a bad list, an untrusted anchor.** Held, with the reason (fail closed).
- **A personal approval on a managed laptop.** Never produces an allow in organisation mode.
- **Revocation.** A higher list version without the entry. Retiring a key stops everything it
  signed at once.

### What is NOT mitigated
- **A person with administrator or root rights** on the machine can replace the anchor, remove the
  managed settings or stop the hook. The design trusts the administrator.
- **A compromised approver key** can sign any list the anchor accepts until the organisation removes
  that key from the anchor.
- **Rollback.** An agent that can write the history folder can swap in an older list that is still
  validly signed and unexpired, undoing a later revocation until that list expires. The report
  carries the list version in use.
- **The laptop's own record is unsigned.** Organisation mode catches a server changing. It does not
  catch an agent forging this machine's last record of a server.
- **Name plus surface.** An entry binds a server's configured name and its tool fingerprints; a
  different server given the same name and an identical surface would match.
- **Plane availability.** A plane that is down or withholds a newer list leaves laptops on the list
  they hold, until it expires plus the 14 days' grace; after that every call is held.
- **Older mcpgawk versions** do not read the organisation anchor at all. Each report carries the
  mcpgawk version it was built by.
- **The send switch.** `MCPGAWK_NO_ORG_SEND=1` stops this machine's reports wherever the user can
  set it; the plane then receives no new reports from that machine.
- **Hook failure** under managed settings (`onFailure`) has not been measured failing on a real
  machine, and Windows has not been measured since 0.1.95.

## The audit log, stated precisely
Every guard decision is written synchronously and **hash-chained**: each row is
`sha256(prev_hash || canonical(fields))`, so an in-place edit, a reorder or a mid-deletion breaks
the link and `verify_chain()` names the first broken row.

What the chain alone **cannot** catch, and we do not pretend it can: a local party who holds the
database can truncate the tail or recompute a fresh, internally-valid chain. Only an **off-box
anchor** closes that — ship the chain head somewhere you do not control, and truncation or a
wholesale rewrite is then detectable at the anchored count. The guarantee is therefore:
**tamper-evident up to the last anchored head**; rows after it are chain-consistent and
crash-integral but still rewritable locally. Do not read it as more than that.

**Tool arguments are never recorded.** The log is metadata — when, which agent, which server.tool,
the decision and its basis — so it cannot become the richest secret on your disk.

## Honest limits
- **Bounded signals are heuristics.** They are tuned for zero false positives on the (non-adversarial)
  corpus they were tested against — they are **not** a guarantee against a crafted evasion.
- mcpgawk **cannot** determine a description's true *intent*, or judge whether a capability is
  dangerous *in your context*. It surfaces; you decide.
- Static scanning alone cannot see behaviour. That is why `verify` exists: it runs the server in a
  sandbox and reports what it actually did. Read the two apart — a scan is what a server *claims*,
  a verify run is what it *did*.
- The token number is an **index**, not a billing-exact Claude count.

If you can reproduce a finding, it's real — every number is reproducible by re-running the command.
