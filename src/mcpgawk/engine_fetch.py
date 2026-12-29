"""`mcpgawk login KEY` on a free install: fetch the paid engine, verify it, install it HERE.

[FOUNDER 2026-09-12] "There should not be free beta and paid path .. everything should be
seamless." Every page told a paying customer to type `mcpgawk login KEY`; on the install they
had, that exited 3 with "the Platform isn't installed" and pointed at an email. The email's
one-liner did the real work. Now `login` is that work.

The mechanism is the one that already exists and is already tested: one POST to the
token-gated endpoint with the key in the body returns a short-lived signed URL, a filename and
a sha256 (`site/api/license-status.js`, `docs/token-gated-install-plan-2026-08-22.md`). The
paid engine never ships in the public wheel — this module only ever fetches it behind a key.

THE ONE RULE FOR WHERE IT GOES: the wheel is installed where the running interpreter lives. A uv
tool environment installs with uv, a pipx venv with pipx, anything else with this interpreter's
own pip. `install.sh` chooses where the FREE package goes and keeps its fallback ladder for
that; this module does not have a ladder, because a second definition of "where mcpgawk is"
would drift from the first.

The three seams (`_post`, `_get`, `_run`) are module attributes so the tests can drive the real
entry point with the network and the installer captured. Free-engine code; syncs public.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import getpass
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from . import terminal
from .safe_http import RedirectRefused, open_within_origin

ENDPOINT = "https://mcp.gawk.dev/api/license-status"

#: Exit codes follow cli.py's own vocabulary: 3 = cannot run (this key does not unlock the
#: engine), 4 = INCOMPLETE (ran but could not finish; 1 means findings, this is neither) — NEVER 0.
#: No failure path prints the word "installed": a customer skimming stderr must never read
#: success into a refusal. The tests pin that as a substring rule over stdout AND stderr.
EXIT_NOT_ELIGIBLE = 3
EXIT_INCOMPLETE = 4


def read_key_from(rest: list[str]) -> tuple[str | None, int]:
    """The key from `login`'s arguments, stdin, or a hidden prompt. Returns (key, exit code if none).

    Review M12: a key typed as an argument sits in shell history, and a key handed to a child
    process as an argument is readable through `ps` by every user on the machine while it runs.
    `--stdin` reads it from standard input (the installer and the free install's hand-over use
    this); a bare `login` at a terminal asks for it without echoing. A bare `login` with no terminal
    prints usage and never waits on a stdin nobody will close (an agent, a CI step).
    """
    if rest and rest[0] == "--stdin":
        key = terminal.clean_secret(sys.stdin.readline())
        if not key:
            print("mcpgawk login: no licence key on standard input. Nothing was saved.", file=sys.stderr)
            return None, 2
        return key, 0
    if rest:
        return terminal.clean_secret(rest[0]), 0
    if terminal.stdin_is_terminal():
        key = terminal.clean_secret(getpass.getpass("Paste your licence key (input hidden): "))
        if not key:
            print("mcpgawk login: no licence key entered. Nothing was saved.", file=sys.stderr)
            return None, 2
        return key, 0
    return None, -1


def request_body(key: str) -> str:
    """Exactly the fields `license-status.js` reads. Pinned as data by the tests."""
    return json.dumps({"licenseKey": key, "want": "engine"})


def _post(url: str, payload: dict) -> tuple[int, dict]:
    """The key, POSTed. S3: never to another origin (safe_http); a refused redirect raises
    RedirectRefused, which `login_with_fetch` says in words."""
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "mcpgawk-login"})
    try:
        with open_within_origin(req, timeout=20, what="the licence server") as resp:  # fixed host
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode() or "{}")
        except Exception:  # noqa: BLE001 — a non-JSON error page is still an error
            body = {}
        return e.code, body


def _get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:          # noqa: S310 — the signed URL
        return resp.read()


def _run(argv: list[str], capture: bool = False, stdin_text: str | None = None) -> int:
    """Run argv. With capture=True the child's output is held and shown ONLY if it fails: the
    installer's progress chatter (uv's package list, its "not on PATH" warning) has no place
    between the two success lines of a login, but its error is exactly what a failed install must
    show. Without capture the child streams, which is what the re-exec of `login` wants.
    `stdin_text` is written to the child's stdin: how the key reaches the re-exec'd `login`
    without sitting in its argv (review M12)."""
    if not capture:
        return subprocess.run(argv, check=False, input=stdin_text, text=True).returncode
    proc = subprocess.run(argv, check=False, capture_output=True, text=True,
                          errors="replace", input=stdin_text)
    if proc.returncode != 0:
        out = ((proc.stdout or "") + (proc.stderr or "")).rstrip()
        if out:
            print(out, file=sys.stderr)
    return proc.returncode


def _download_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix="mcpgawk-engine-"))


def _on_windows() -> bool:
    return os.name == "nt"


def install_steps(wheel: Path) -> list[list[str]]:
    """The ONE rule: install where this interpreter lives. The commands, in order.

    `login` runs from the install it replaces, so only mcpgawk itself is replaced, never the
    packages it needs: Windows will not replace a file in use, and login has compiled ones loaded
    (cryptography, cffi, pydantic_core). Measured 29 Dec 2026 on windows-latest: replacing them all
    failed for every kind of install, and left three of the four with no working mcpgawk."""
    prefix = Path(sys.prefix)
    uv = shutil.which("uv")
    if not _on_windows():
        # Both rebuild the tool's whole environment. On Windows that deletes the folder this
        # command is running from and stops half-way, so there the wheel goes into this interpreter.
        if (prefix / "uv-receipt.toml").exists() and uv:
            return [[uv, "tool", "install", "--force", str(wheel)]]
        pipx = shutil.which("pipx")
        if "pipx" in prefix.parts and pipx:
            return [[pipx, "install", "--force", str(wheel)]]
    # A plain venv installs with its own pip — unless it has none. `uv venv` creates no pip, so
    # `uv venv && uv pip install mcpgawk` (a common path) reached here and died AFTER the engine
    # was fetched: "No module named pip" (measured on the published 0.1.52, 2026-09-22). When pip
    # is absent and uv is on PATH, let uv install into THIS interpreter — still the one rule.
    if _has_pip() is False and uv:
        return [[uv, "pip", "install", "--quiet", "--python", sys.executable,
                 "--reinstall-package", "mcpgawk", str(wheel)]]
    pip = [sys.executable, "-m", "pip", "install", "--quiet"]
    # What is missing first: pip puts everything back when that fails. Then mcpgawk alone, by
    # force, because the free and the Platform build may carry the same version number.
    return [[*pip, str(wheel)], [*pip, "--force-reinstall", "--no-deps", str(wheel)]]


def install_argv(wheel: Path) -> list[str]:
    """The step that replaces mcpgawk: the last of `install_steps`."""
    return install_steps(wheel)[-1]


def _launcher_in_use() -> bool:
    """Whether Windows will refuse to replace this install's own `mcpgawk.exe`, because this command
    was started by it. A running program cannot be opened for writing; nothing is written here. A
    uv tool or pipx command is started by a copy elsewhere, so its own launcher is free."""
    if not _on_windows():
        return False
    try:
        with open(Path(sys.prefix) / "Scripts" / "mcpgawk.exe", "r+b"):
            return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _has_pip() -> bool:
    """Whether `python -m pip` would run in this interpreter. Isolated so a test can decide."""
    import importlib.util
    return importlib.util.find_spec("pip") is not None


def _own_binary() -> str:
    """The `mcpgawk` this process was launched as — the one the install just replaced."""
    here = Path(sys.prefix) / ("Scripts/mcpgawk.exe" if _on_windows() else "bin/mcpgawk")
    if here.exists():
        return str(here)
    return shutil.which("mcpgawk") or "mcpgawk"


USAGE = (
    "usage: mcpgawk login             (asks for the key, input hidden)\n"
    "       mcpgawk login --stdin     (reads the key from standard input)\n"
    "       mcpgawk login '<licence-key>'\n\n"
    "The first two keep the key out of your shell history and off the command line, where other\n"
    "users on this machine can see it. If you pass it as an argument, keep it in single quotes so\n"
    "your shell passes it through whole.\n\n"
    "Your key is the only thing you add. With it, `login` fetches the paid engine (pre-built,\n"
    "checksum-verified, gated on the key), installs it beside the free scanner, and saves the key\n"
    "so the paid capabilities unlock. Lost the key? It is in your subscription or trial email;\n"
    "reply to that email, or see https://mcp.gawk.dev/activate.html. The free scanner\n"
    "(`mcpgawk scan`) keeps working either way."
)


_BETA_SHAPE = re.compile(r"^gawk-beta\..+\.[0-9a-f]{32}$")   # greedy: a name may contain a dot


def looks_truncated(key: str) -> bool:
    """A beta grant ends in `.<32 hex>`. A key that lost its tail — pasted unquoted, the shell split
    an old `|`-bodied key at the first pipe; or hand-copied short — reaches `login` without a
    signature section. Caught HERE, before any network call, with the one fix named. The body is
    matched greedily because a tester's name may contain a dot (the paid verifier uses rpartition
    for the same reason)."""
    return key.startswith("gawk-beta.") and not _BETA_SHAPE.match(key)


def _held_open() -> str:
    """What else runs from this install, as words; "" when nothing does or it cannot be told
    (only Windows can tell, and only Windows locks a running install). Only for a uv tool install:
    that is the reinstall measured to fail half-way (2026-12-15); pip and pipx are not measured,
    and an unmeasured refusal would turn away a trial user who has an agent open."""
    try:
        if not (Path(sys.prefix) / "uv-receipt.toml").exists():
            return ""
        from . import install_holders
        found = install_holders.holders()
        return install_holders.said(found) if found else ""
    except Exception:                              # noqa: BLE001 — a check must never cost a login
        return ""


def _other_copies() -> str:
    """The launcher is in use: by which other copies, as words; "" when only by this command.
    Started as `python -m mcpgawk` this command does not hold it, so another copy does even where
    Windows will not say which."""
    from . import install_holders
    try:
        found = install_holders.holders()
    except Exception:                              # noqa: BLE001 - cannot read is "cannot tell"
        found = None
    if found:
        return install_holders.said(found)
    if os.path.basename(sys.argv[0] or "") == "__main__.py":
        # Approved 29 Dec 2026 (the founder's "yes")
        return "every other running copy of mcpgawk (agent sessions, the panel)"
    return ""


def login_with_fetch(key: str) -> int:
    """Fetch → verify → install here → re-exec `mcpgawk login KEY` from the new binary."""
    if looks_truncated(key):
        print("mcpgawk login: that key is incomplete — a grant ends in `.<32 hex characters>` and this "
              "one does not — it was cut short in the paste. Run it again with the whole key, in single "
              "quotes:  mcpgawk login 'gawk-beta.…'", file=sys.stderr)
        return EXIT_NOT_ELIGIBLE
    in_use = _launcher_in_use()
    held = _held_open() or (_other_copies() if in_use else "")
    if held:
        # W17: this command reinstalls mcpgawk where it lives. On Windows a copy still running from
        # that folder makes the reinstall fail half-way (measured 2026-12-15 with uv), so stop
        # before anything is fetched or removed. Words: FOUNDER yes, 23 Dec 2026.
        print(f"mcpgawk login: close these first, then run this again: {held}. While a copy "
              "of mcpgawk runs, replacing it fails half-way and leaves every MCP call blocked. "
              "Nothing changed on this machine.", file=sys.stderr)
        return EXIT_INCOMPLETE
    if in_use:
        # Plain where it can be: that line works in both PowerShell and cmd. With a space in the path
        # it needs PowerShell's `&`.
        python = f'& "{sys.executable}"' if " " in sys.executable else sys.executable
        # Approved 29 Dec 2026 (the founder's "yes")
        print("mcpgawk login: Windows cannot replace mcpgawk.exe while it runs this command. Nothing "
              f'changed on this machine. Run this instead: {python} -m mcpgawk login',
              file=sys.stderr)
        return EXIT_INCOMPLETE
    print("Fetching the paid engine with your key (pre-built, checksum-verified) …", flush=True)
    try:
        status, body = _post(ENDPOINT, json.loads(request_body(key)))
    except RedirectRefused as exc:
        # Not "not available right now": the service answered, with a redirect we do not follow.
        print(f"mcpgawk login: {exc}. Nothing changed on this machine.", file=sys.stderr)
        return EXIT_INCOMPLETE
    if status == 403:
        print("mcpgawk login: this key does not unlock the engine — it is not on a live trial or "
              "subscription. Subscribe at https://mcp.gawk.dev/subscribe, start a free trial at "
              "https://mcp.gawk.dev/trial.html, or check you pasted the whole key in single "
              "quotes.", file=sys.stderr)
        return EXIT_NOT_ELIGIBLE
    if status != 200 or not all(body.get(k) for k in ("url", "filename", "sha256")):
        print(f"mcpgawk login: the engine download is not available right now (HTTP {status}). "
              "Nothing changed on this machine. Try again in a minute.", file=sys.stderr)
        return EXIT_INCOMPLETE

    dest = _download_dir() / str(body["filename"]).split("/")[-1]
    try:
        data = _get(str(body["url"]))
    except Exception as e:  # noqa: BLE001 — network; say so, never pretend
        print(f"mcpgawk login: the download did not complete ({type(e).__name__}). Nothing changed "
              "on this machine. Try again in a minute.", file=sys.stderr)
        return EXIT_INCOMPLETE
    got = hashlib.sha256(data).hexdigest()
    if got != str(body["sha256"]).lower():
        print("mcpgawk login: the downloaded engine's sha256 does not match what the server "
              f"published (got {got[:16]}, want {str(body['sha256'])[:16]}). Refusing to install "
              "it. Nothing changed on this machine. Re-run; if it happens again, mail "
              "hello@nativerse-ventures.com with this line.", file=sys.stderr)
        return EXIT_INCOMPLETE
    dest.write_bytes(data)
    print(f"  ✓ engine {body.get('version', '')} fetched and checksum-verified", flush=True)

    print(f"  installing into {sys.prefix} …", flush=True)
    for argv in install_steps(dest):
        rc = _run(argv, capture=True)     # quiet on success; the installer's chatter is not the login's
        if rc != 0:
            break
    try:
        dest.unlink()
    except OSError:
        pass
    if rc != 0:
        print(f"mcpgawk login: the install command exited {rc}: {' '.join(argv[:-1])} <wheel>. "
              "Nothing was activated.", file=sys.stderr)
        return EXIT_INCOMPLETE
    print("  ✓ paid engine installed", flush=True)
    # 6 — the platform's own `login` saves the key; run it from the binary that now has it. The
    # key goes over stdin, never argv: argv is readable through `ps` by every user on the machine
    # for as long as that login's network check runs (review M12).
    # An engine older than 0.1.94 has no `--stdin` and would read the flag as the key and refuse
    # it, so ask the new binary first; only an engine that cannot read stdin gets the argument.
    own = _own_binary()
    if _reads_stdin(own):
        return _run([own, "login", "--stdin"], stdin_text=key + "\n")
    return _run([own, "login", key])


def _reads_stdin(binary: str) -> bool:
    """Whether this `mcpgawk` binary's `login` takes `--stdin` (0.1.94 and later)."""
    try:
        proc = subprocess.run([binary, "login", "--help"], check=False, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return "--stdin" in (proc.stdout or "")
