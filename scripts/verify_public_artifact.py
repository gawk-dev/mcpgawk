#!/usr/bin/env python3
"""Open the box that leaves the building: prove a built public artefact carries no paid code.

WHY THIS EXISTS (2026-08-02). Publishing the paid engine to PyPI is unrecoverable — you cannot
unsee a wheel someone has downloaded. Everything that protected against it was source-level or
config-level: `public_sync` copies a curated list, `pyproject` names the packages, and a gate test
reads both. Nothing ever opened the built `.whl`/`.tar.gz` and looked. A packaging change, a
stray `include`, or a build backend that follows a symlink would ship paid code with every gate
still green — the same class as "test the artefact, not the sources".

WHAT IS AND IS NOT PAID. `src/gawk_platform/` is paid: enforce (the gateway), monitor, finix,
trustindex, receipt. The scanner, guard, decide and the BUNDLED VERIFY ENGINE are free and MUST
ship — an over-eager exclusion that drops `_bundled/verify` breaks the free product just as badly
as a leak, so this checks both directions.

ONE LEGITIMATE MENTION. The free CLI names `gawk_platform` inside a guarded optional import (the
licence-gated dispatcher: `from gawk_platform.cli import run_pillar`, caught and turned into
"platform unavailable"). A textual mention is therefore NOT a failure; a paid MODULE, a declared
dependency, or a missing free module IS.

Usage:
    python scripts/verify_public_artifact.py dist/mcpgawk-0.1.23-py3-none-any.whl [more...]
    python scripts/verify_public_artifact.py --build ~/devtools/mcpgawk-public

Exit codes: 0 clean · 1 a paid artefact would have shipped · 2 could not check (never treat as ok).
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

#: Paid package roots. A member under any of these must never appear in a public artefact.
PAID_PREFIXES = ("gawk_platform/",)

#: Paid subsystems, checked by name as well as by package root so a re-homed module is still
#: caught (e.g. someone moves `enforce/` up a level to "simplify packaging").
PAID_MODULE_NAMES = ("trustindex", "finix", "receipt.py")

#: EVERY top-level directory and module of src/gawk_platform whose name src/mcpgawk does not also
#: use (review K3, 2026-11-12). Until then only the three names above were checked, so a paid
#: `enforce/`, `monitor/` or `licensing.py` moved under `mcpgawk/` shipped with the gate green.
#: Written out here because this file also runs in the PUBLIC repo, where the paid tree does not
#: exist; tests/test_public_artifact_gate.py derives both sets from the paid tree and fails the
#: moment they differ, so a new paid module cannot be forgotten. Shared names (cli.py, adapters,
#: _bundled) cannot be told apart by name; the package-root check covers those.
PAID_DIRS = ("detectors", "enforce", "finix", "monitor", "plane", "trustindex")
PAID_FILES = ("licensing.py", "receipt.py", "schema.py", "secrets.py", "source_audit.py")


def _re_homed_paid(member: str) -> bool:
    """Is `member` a paid module sitting inside OUR package? Only the path below a `mcpgawk/`
    segment is judged, and never below `_bundled/` (vendored JavaScript may well have a folder
    called `monitor`)."""
    segs = member.split("/")
    if "mcpgawk" not in segs:
        return False
    below = segs[segs.index("mcpgawk") + 1:]
    if "_bundled" in below:
        return False
    return any(d in below[:-1] for d in PAID_DIRS) or (bool(below) and below[-1] in PAID_FILES)

#: Free things the public package MUST contain. Over-exclusion is a failure too: a wheel with no
#: verify engine is a broken free product, and a "clean" report would be hiding that.
REQUIRED_MEMBERS = ("mcpgawk/__init__.py", "mcpgawk/discover.py", "mcpgawk/cli.py")

#: Credential shapes that must never be inside a published file. Matches are reported by PATTERN
#: and member path only — never by value, or the report becomes the leak.
SECRET_PATTERNS = (
    re.compile(rb"gawk_sk_[A-Za-z0-9_\-]{16,}"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(rb"\bsk-[A-Za-z0-9]{32,}\b"),
    re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

_TEXTUAL = (".py", ".json", ".toml", ".md", ".txt", ".yaml", ".yml", ".js", ".cfg")


def _is_sdist(path: Path) -> bool:
    return path.name.endswith((".tar.gz", ".tgz"))


def _scanned(member: str) -> bool:
    """Every member `check` reads the bytes of: metadata, and anything §4 or §5 may scan."""
    return member.endswith(("METADATA", "PKG-INFO") + _TEXTUAL + (".json",))


def _contents(path: Path) -> tuple[list[str], dict[str, bytes]]:
    """Every member name, and the bytes of every member `check` reads, from ONE pass.

    Reading member by member re-opened a gzip tar per read and re-walked it from the start: the
    real public sdist took 418 s to check (measured 2026-10-05). A wheel is a zip and seeks
    cheaply, but one pass for both keeps a single reading rule.
    """
    if path.suffix in (".whl", ".zip"):
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            return names, {m: z.read(m) for m in names if _scanned(m)}
    if not _is_sdist(path):
        raise ValueError(f"{path.name}: not a wheel or sdist")
    names, out = [], {}
    with tarfile.open(path) as t:
        for info in t:
            names.append(info.name)
            if _scanned(info.name):
                f = t.extractfile(info)
                out[info.name] = f.read() if f else b""
    return names, out


def _members(path: Path) -> list[str]:
    return _contents(path)[0]


def _logical(path: Path, member: str) -> str:
    """An sdist nests everything under `name-version/`; compare on the path inside that."""
    if _is_sdist(path) and "/" in member:
        return member.split("/", 1)[1]
    return member


def check(path: Path) -> list[str]:
    """Every reason this artefact must not be published. Empty list means clean."""
    problems: list[str] = []
    members, blobs = _contents(path)
    pairs = [(m, _logical(path, m)) for m in members]

    # 1. PAID CODE — the failure this file exists to prevent.
    for _raw, m in pairs:
        if any(m.startswith(p) or f"/{p}" in m for p in PAID_PREFIXES):
            problems.append(f"PAID MODULE in artefact: {m}")
        elif any(n in m for n in PAID_MODULE_NAMES) or _re_homed_paid(m):
            problems.append(f"PAID SUBSYSTEM in artefact: {m}")

    # 2. A DECLARED DEPENDENCY on the paid half would install it even with no file present.
    for raw, m in pairs:
        if m.endswith(("METADATA", "PKG-INFO")):
            for line in blobs[raw].splitlines():
                low = line.lower()
                if low.startswith(b"requires-dist:") and b"gawk" in low and b"platform" in low:
                    problems.append(f"paid dependency declared: {line.decode(errors='replace')}")

    # 3. OVER-EXCLUSION is a failure too — a free product missing its own modules.
    for req in REQUIRED_MEMBERS:
        if not any(m.endswith(req) for _raw, m in pairs):
            problems.append(f"MISSING free module the public package needs: {req}")
    if not any("_bundled/verify" in m for _raw, m in pairs):
        problems.append("MISSING _bundled/verify — the verify engine is FREE and must ship")

    # 4. SECRETS. Cheap, and the one mistake with no recall path.
    #
    # VENDORED DEPENDENCIES ARE NOT SCANNED FOR SECRETS, deliberately. The first run of this gate
    # flagged `_bundled/verify/node_modules/jose/.../import.js` because the JWT library carries a
    # PEM private-key header as a PARSING CONSTANT. That is library code doing its job, not
    # a leak. A detector that cries on every crypto dependency gets switched off, and a gate people
    # switch off protects nothing (see the redactor-over-matching lesson). Vendored trees come from
    # a lockfile; the real risk is OUR OWN files carrying a credential, and those are still scanned.
    # Paid-code detection above still covers every member, vendored or not.
    # TEST FILES are skipped for the same reason: you cannot test a secret detector without
    # secret-SHAPED strings, and our suite carries fake GitHub/AWS tokens on purpose. They ship in
    # the sdist, so scanning them guarantees permanent noise. The paid-code checks above still
    # cover tests/ — an sdist shipping paid tests is caught.
    for raw, m in pairs:
        if not m.endswith(_TEXTUAL) or "node_modules/" in m or m.startswith("tests/"):
            continue
        try:
            blob = blobs[raw]
        except Exception:                         # noqa: BLE001 — unreadable member is reported
            problems.append(f"could not read {m} to scan for secrets")
            continue
        for pat in SECRET_PATTERNS:
            if pat.search(blob):
                problems.append(f"CREDENTIAL-SHAPED STRING in {m} (pattern {pat.pattern!r})")

    # 5. THE BUILD MACHINE'S OWN PATHS. Not a credential, so §4 never looked for it — and §4
    # skips `node_modules/` entirely, which is exactly where it hid.
    #
    # `pnpm deploy` resolves the two workspace deps to an ABSOLUTE file-scheme URL naming the
    # build machine's home directory, and npm copies that literal into both `package.json` and
    # the `package-lock.json` it generates. Both ride into the wheel. Measured 2026-09-10
    # against the artefact PyPI
    # actually serves: 0.1.34, 0.1.40 and 0.1.41 each ship two files naming the author's macOS
    # username and full repo layout. Harmless to run, but this is a product whose claim is that
    # nothing leaves your machine, and a reviewer who unzips the wheel finds the author's home
    # directory in it.
    #
    # The build now scrubs these (`hatch_build._scrub_build_paths`). This is the gate that proves
    # the scrub ran, checked on the built artefact rather than on the source that was supposed to
    # produce it — vendored trees included, because that is where it was.
    for raw, m in pairs:
        # `tests/` is skipped for the reason §4 gives about secret-shaped strings: you cannot test
        # a path detector without path-shaped fixtures, and the gate for this very check carries
        # them on purpose. Tests ship in the sdist, so scanning them guarantees permanent noise.
        if not m.endswith(_TEXTUAL + (".json",)) or m.startswith("tests/"):
            continue
        try:
            blob = blobs[raw]
        except Exception:                         # noqa: BLE001 — already reported above if textual
            continue
        # SPELLED APART on purpose. Written whole, these literals make THIS FILE match its own
        # detector — and it ships inside the sdist, so the gate would fail every release by
        # reading itself. Exactly the trap `test_the_gate_does_not_match_its_own_source` already
        # guards for SECRET_PATTERNS; caught here by the suite the first time this check ran
        # against the real public build.
        _scheme = b"file://" + b"/"
        for _home in (b"Users", b"home", b"root", b"c:"):
            marker = _scheme + _home + b"/"
            if marker.lower() in blob.lower():
                problems.append(
                    f"BUILD MACHINE PATH in artefact: {m} contains "
                    f"{marker.decode()!r} — the wheel names the build machine's home directory"
                )
                break
    return problems


def build_public(repo: Path, outdir: Path | None = None) -> list[Path]:
    """Build sdist AND wheel from the public repo. Both are published, so both are checked.

    `outdir` exists because a temp directory made this gate check a different file from the one
    that ships. Building into `mktemp` left `dist/` untouched, so `preflight_release.sh`'s
    self-test picked the newest wheel THERE — `mcpgawk-0.1.22`, four weeks stale — planted a paid
    module in that, and reported the gate live for a release it had never seen (found 2026-09-09,
    while cutting 0.1.40). The verifier was working; it was pointed at the wrong artefact. A gate
    must watch the shipped copy.
    """
    # ALWAYS build into a fresh temp dir, then copy out. Building straight into `dist/` and
    # globbing it returned every artefact ever built there — 0.1.0's sdist among them, which fails
    # today's completeness rules — so the gate refused a perfectly good release. What is built and
    # what happens to be lying in the directory are different sets, and only the first is ours.
    staging = Path(tempfile.mkdtemp(prefix="gawk-public-dist-"))
    subprocess.run([sys.executable, "-m", "build", "--outdir", str(staging), str(repo)],
                   check=True, capture_output=True)
    built = sorted(staging.glob("*.whl")) + sorted(staging.glob("*.tar.gz"))
    if outdir is None:
        return built
    dest = Path(outdir)
    dest.mkdir(parents=True, exist_ok=True)
    return [Path(shutil.copy2(b, dest / b.name)) for b in built]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("artifacts", nargs="*", type=Path)
    ap.add_argument("--build", type=Path, metavar="PUBLIC_REPO",
                    help="build sdist+wheel from this repo and check both")
    ap.add_argument("--outdir", type=Path, default=None,
                    help="write the built artefacts here instead of a temp dir, so the caller can "
                         "verify and publish THE SAME files (see build_public)")
    ap.add_argument("--print-built", action="store_true",
                    help="print each built artefact path on stdout, one per line, after the checks")
    args = ap.parse_args(argv)

    paths = list(args.artifacts)
    if args.build:
        try:
            built = build_public(args.build, args.outdir)
            paths += built
        except subprocess.CalledProcessError as exc:
            print(f"verify-public-artifact: BUILD FAILED — cannot verify what was not built\n"
                  f"{(exc.stderr or b'').decode(errors='replace')[-2000:]}", file=sys.stderr)
            return 2
    if not paths:
        print("verify-public-artifact: nothing to check — refusing to report success",
              file=sys.stderr)
        return 2

    failed = False
    for p in paths:
        try:
            problems = check(p)
        except Exception as exc:                  # noqa: BLE001 — unknown means UNVERIFIED, not ok
            print(f"verify-public-artifact: {p.name}: COULD NOT CHECK ({exc})", file=sys.stderr)
            return 2
        if problems:
            failed = True
            print(f"verify-public-artifact: {p.name}: REFUSING TO PUBLISH", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
        else:
            print(f"verify-public-artifact: {p.name}: clean "
                  f"({len(_members(p))} members checked)")
    # Hand the caller the EXACT paths that were checked, so a self-test or an upload cannot drift
    # onto a different file. Only on success: naming artefacts that failed would invite publishing
    # them. Printed last so the human-readable lines above stay first.
    if args.print_built and not failed:
        for p in paths:
            print(p)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
