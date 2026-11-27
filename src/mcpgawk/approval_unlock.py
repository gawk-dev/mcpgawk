"""`mcpgawk approvals unlock`: the way back from `approvals lock` (FOUNDER 2026-11-24, "build unlock").

Before this the only undo was `sudo rm` of the anchor, written in no command and no doc, and
first run and status now recommend the lock to every personal-machine developer (H1).

Unlocking weakens the machine, so it needs everything locking needs, and the passphrase as well:
  1. no agent in sight (`approval_blocked_reason`, the gate `approve` and `lock` use);
  2. the approval passphrase, which must unlock the key the anchor trusts (it proves the person who
     locked is the one unlocking);
  3. a visible yes on the terminal;
  4. the admin step: `sudo rm` of the root-owned anchor. sudo asks for the computer's password.

What stays: every approval, signed or not. On an unlocked machine the signature is not read, so
the servers approved under the lock still pass. The encrypted key file stays too; `approvals lock`
asks before replacing it.

Forgotten passphrase: the admin removes the anchor by hand (the same file, with sudo). That path is
said, because it needs the computer's password, which an agent does not have either.

Not loaded by the agent hook.
"""
from __future__ import annotations

import sys
from pathlib import Path

from . import approval_lock as al


def remove_anchor_commands(dest: Path) -> list[list[str]]:
    """The one privileged step, run through `sudo` in the person's own terminal."""
    return [["sudo", "rm", "-f", "--", str(dest)]]


def remove_anchor() -> al.Anchor:
    """Remove the anchor via `remove_anchor_commands`, then read the path back through the same
    checks every reader uses. The returned Anchor says whether it went."""
    dest = al.anchor_path()
    if dest is None:
        return al.read_anchor()
    for cmd in remove_anchor_commands(dest):
        if al._run_privileged(cmd) != 0:
            break
    return al.read_anchor()


def _err(msg: str) -> None:
    print(f"mcpgawk approvals unlock: {msg}", file=sys.stderr)


def unlock_command(path: str | None) -> int:
    from .baseline import approval_blocked_reason
    blocked = approval_blocked_reason()
    if blocked:
        _err(f"refusing — {blocked}")
        return 4
    anchor = al.read_anchor()
    if anchor.status == "unsupported":
        print(f"Not locked — {anchor.why}. Nothing changed.")
        return 0
    if anchor.status == "untrusted":
        _err(f"the file at {anchor.path} is not a lock mcpgawk trusts ({anchor.why}); it is already "
             f"ignored. Look at it and remove it yourself.")
        return 1
    if anchor.status != "trusted":
        print("Not locked. Nothing changed.")
        return 0
    forgot = (f"Forgotten passphrase? An admin can remove the lock by hand: "
              f"sudo rm '{anchor.path}'")
    try:
        passphrase = al.read_passphrase("Approval passphrase (never give it to an agent): ")
    except al.NoTerminal:
        _err("there is no terminal to type the passphrase in. Run it yourself, in your own "
             "terminal.")
        return 4
    try:
        al.unlock(passphrase, path)
    except (al.WrongPassphrase, al.NotTheAnchoredKey) as exc:
        _err(f"refusing — {exc}. Nothing changed.\n{forgot}")
        return 4
    try:
        yes = al.ask("Unlock? Approvals will no longer need your passphrase, so a program running "
                     "as you could approve a server. Servers you approved stay approved. [y/N] ")
    except al.NoTerminal:
        _err("there is no terminal to answer in. Nothing changed.")
        return 4
    if yes.lower() not in ("y", "yes"):
        print("Nothing changed.")
        return 1
    print(f"The one admin step: removing {anchor.path}. Your computer's password is asked for next.")
    after = remove_anchor()
    if after.status == "trusted":
        _err("NOT unlocked — the admin step did not complete. Nothing else changed.")
        return 4
    print(f"✓ unlocked — approvals on this machine no longer need your passphrase. The encrypted key "
          f"stays at {al.key_path(path)}; `mcpgawk approvals lock` asks before replacing it.")
    return 0
