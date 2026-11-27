"""Whether a Windows file is a root-owned-equivalent trust file (W3; the organisation anchor on Windows).

On POSIX the anchor's trust is "owned by root, writable by nobody else" (approval_lock.ownership_problems).
On Windows os.stat cannot say that: st_uid is 0 for every file and the write bits only mirror the
read-only attribute. So the security descriptor is read in-process (ctypes, stdlib only: the agent hook
loads this module) and judged by one pure rule, `judge`, testable on any OS:

* the OWNER is Administrators, SYSTEM or TrustedInstaller;
* there IS a DACL (a missing DACL grants everyone everything);
* no ALLOW entry that applies to the object itself (inherit-only entries are skipped) gives anyone else a
  right to write, append, change attributes, delete, change permissions or take ownership;
* it is not a reparse point (a junction or symlink would point the check somewhere else).

The folder comes from the OS (SHGetKnownFolderPath(FOLDERID_ProgramData)), never from %PROGRAMDATA%: the
agent sets the hook's environment, and a redirected variable would make a managed laptop read as personal.

Device management must create the folder with inheritance BROKEN: ProgramData's default lets Users create
and write inside new subfolders, which this rule refuses (docs/windows-org-anchor.md has the commands).
"""
from __future__ import annotations

import sys
from pathlib import Path

#: Well-known SIDs allowed to own, and to write, a trust file.
ADMINISTRATORS = "S-1-5-32-544"
SYSTEM = "S-1-5-18"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
TRUSTED = frozenset({ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER})

ACCESS_ALLOWED_ACE_TYPE = 0x0
#: Every ALLOW-family ACE type: plain, object, callback, callback-object. An allow entry of any of
#: these that grants a write right to an account not in TRUSTED makes the file untrusted.
ALLOW_TYPES = frozenset({0x0, 0x5, 0x9, 0xB})
INHERIT_ONLY_ACE = 0x08
#: Rights that let a holder change what the file says or who controls it.
WRITE_RIGHTS = (0x0002      # FILE_WRITE_DATA / FILE_ADD_FILE
                | 0x0004    # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
                | 0x0010    # FILE_WRITE_EA
                | 0x0040    # FILE_DELETE_CHILD
                | 0x0100    # FILE_WRITE_ATTRIBUTES
                | 0x10000   # DELETE
                | 0x40000   # WRITE_DAC
                | 0x80000   # WRITE_OWNER
                | 0x10000000  # GENERIC_ALL
                | 0x40000000)  # GENERIC_WRITE


def judge(owner: str | None, aces: "list[tuple[int, int, int, str]] | None",
          reparse: bool) -> list[str]:
    """Why a file or folder with this owner, these ACEs `(type, flags, mask, sid)` and this reparse
    flag cannot be trusted; [] when it can. `aces` None means the object has NO DACL."""
    problems: list[str] = []
    if reparse:
        problems.append("it is a link (a reparse point), not the file itself")
    if owner not in TRUSTED:
        problems.append("it is not owned by Administrators or SYSTEM")
    if aces is None:
        problems.append("it has no access list, so anyone may change it")
        return problems
    others = sorted({sid for (typ, flags, mask, sid) in aces
                     if typ in ALLOW_TYPES and not flags & INHERIT_ONLY_ACE
                     and mask & WRITE_RIGHTS and sid not in TRUSTED})
    if others:
        problems.append("accounts other than Administrators and SYSTEM may change it "
                        f"({', '.join(others)})")
    return problems


# ── the Windows reads (ctypes); never imported for its side effects on other systems ─────────────────

#: Where Windows records ProgramData (HKLM: only administrators can change it).
PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def expand_programdata(raw: object, windows_dir: str | None) -> Path | None:
    """The registry's ProgramData value with %SystemDrive% taken from the Windows directory the
    KERNEL reports, never from the environment. Anything else unexpanded, a relative result, or a
    drive that is not a plain letter gives None (the caller holds). Pure, so it is tested on every OS.

    Measured on Windows CI 2026-11-25 (run 45584548833): SHGetKnownFolderPath(FOLDERID_ProgramData)
    expands the stored "%SystemDrive%\\ProgramData" from the CALLING PROCESS's environment. The hook's
    environment is the agent's, so a missing SystemDrive held every call and a wrong one made the
    lookup fail or follow the agent's choice."""
    import ntpath
    import re
    if not isinstance(raw, str) or not raw.strip() or not windows_dir:
        return None
    drive = ntpath.splitdrive(windows_dir)[0]
    if not re.fullmatch(r"[A-Za-z]:", drive):
        return None
    value = re.sub(r"(?i)%SystemDrive%", lambda _m: drive, raw.strip())
    if "%" in value:
        return None
    if not re.fullmatch(r"[A-Za-z]:\\.*", value):
        return None
    return Path(value)


def programdata() -> Path | None:
    """ProgramData as the OS records it, or None when it cannot be read (the caller holds). Read
    from HKLM, with %SystemDrive% from GetSystemWindowsDirectoryW (kernel), so no variable the agent
    sets can move or break it (expand_programdata)."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST) as key:
            raw, _kind = winreg.QueryValueEx(key, "ProgramData")
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, len(buf))
    except (OSError, AttributeError, ImportError):
        return None
    if not n or n >= len(buf):
        return None
    return expand_programdata(raw, buf.value)


#: TESTS ONLY: the organisation anchor folder. Production leaves it None and asks the OS for
#: ProgramData (programdata above). A module setting, never an environment variable: the agent sets
#: the hook's environment.
ANCHOR_DIR: Path | None = None


def org_anchor_dir() -> Path | None:
    """<ProgramData>\\mcpgawk, where device management puts the organisation anchor, or None when
    ProgramData cannot be found (the caller holds). ONE rule for the guard hook and org_trust. It
    lives here, not in org_trust, so the hook on a personal machine can ask "is there an
    organisation anchor?" without loading an organisation module."""
    if ANCHOR_DIR is not None:
        return Path(ANCHOR_DIR)
    pd = programdata()
    return None if pd is None else pd / "mcpgawk"


def read_security(path: str) -> "tuple[str | None, list[tuple[int, int, int, str]] | None, bool]":
    """(owner SID, ACEs or None for no DACL, is a reparse point) for `path`. Raises OSError."""
    import ctypes
    from ctypes import wintypes
    advapi32, kernel32 = ctypes.windll.advapi32, ctypes.windll.kernel32
    INVALID = 0xFFFFFFFF
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    attrs = kernel32.GetFileAttributesW(ctypes.c_wchar_p(path))
    if attrs == INVALID:
        raise OSError(ctypes.get_last_error() or 2, "cannot read the file's attributes", path)
    reparse = bool(attrs & 0x400)

    SE_FILE_OBJECT, OWNER, DACL = 1, 0x1, 0x4
    owner_sid, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(ctypes.c_wchar_p(path), SE_FILE_OBJECT, OWNER | DACL,
                                        ctypes.byref(owner_sid), None, ctypes.byref(dacl), None,
                                        ctypes.byref(sd))
    if rc != 0:
        raise OSError(rc, "cannot read the file's security", path)
    try:
        def sid_text(psid) -> str | None:
            s = ctypes.c_wchar_p()
            if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(s)):
                return None
            try:
                return s.value
            finally:
                kernel32.LocalFree(s)

        owner = sid_text(owner_sid) if owner_sid else None
        if not dacl.value:
            return owner, None, reparse

        class ACL(ctypes.Structure):
            _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte),
                        ("AclSize", wintypes.WORD), ("AceCount", wintypes.WORD), ("Sbz2", wintypes.WORD)]

        class ACE_HEADER(ctypes.Structure):
            _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.WORD)]

        acl = ACL.from_address(dacl.value)
        aces: list[tuple[int, int, int, str]] = []
        for i in range(acl.AceCount):
            p = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, i, ctypes.byref(p)):
                raise OSError(ctypes.get_last_error() or 5, "cannot read an access entry", path)
            hdr = ACE_HEADER.from_address(p.value)
            mask = ctypes.c_uint32.from_address(p.value + 4).value
            # ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE: header (4) + mask (4) + SID. Other types carry
            # object GUIDs first; they are recorded as unknown, which `judge` ignores unless ALLOW.
            sid = sid_text(ctypes.c_void_p(p.value + 8)) if hdr.AceType in (0, 1) else "?"
            aces.append((hdr.AceType, hdr.AceFlags, mask, sid or "?"))
        return owner, aces, reparse
    finally:
        kernel32.LocalFree(sd)


def current_user_sid() -> str | None:
    """The SID of the account this process runs as, or None when it cannot be read. The same
    string elevated and not: elevation changes the token's groups, not its user."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                              ctypes.POINTER(wintypes.HANDLE)]
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                 wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            return None                                   # 0x0008 = TOKEN_QUERY
        try:
            size = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))   # 1 = TokenUser
            if not size.value:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
                return None
            psid = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer
            text = ctypes.c_void_p()
            if not psid or not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(text)):
                return None
            try:
                return ctypes.wstring_at(text.value)
            finally:
                kernel32.LocalFree(text)
        finally:
            kernel32.CloseHandle(token)
    except Exception:                                     # noqa: BLE001 - cannot tell is None
        return None


def system_program(name: str) -> str | None:
    """<Windows>\\System32\\<name>, from the kernel (GetSystemWindowsDirectoryW), never from PATH:
    the agent sets the environment, and a product that runs `icacls` by bare name runs whatever
    that PATH finds first."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, len(buf))
        if not n or n >= len(buf):
            return None
        path = Path(buf.value) / "System32" / name
        return str(path) if path.is_file() else None
    except Exception:                                     # noqa: BLE001
        return None


#: Folders already looked at in this process (the look costs a security read).
_owner_let_in: set[str] = set()
#: Full control; an entry that folders AND files below inherit; the inherit-only flag.
_FULL, _INHERITS, _INHERIT_ONLY = 0x1F01FF, 0x03, 0x08


def let_the_owner_in(folder: "str | Path") -> None:
    """Give this account its OWN inheritable entry on one of its state folders. Windows only.

    Current Python releases create a mode-0700 folder with an access list of SYSTEM, Administrators
    and OWNER RIGHTS, and nothing naming the user (measured on 3.12.10, 3.13.17 and 3.15). A file
    made there by an ELEVATED process is owned by the Administrators group, so OWNER RIGHTS is no
    longer the user, and the same person's ordinary session cannot open it. Measured on the laptop
    2026-11-26 (an elevated `mcpgawk scan` shut the user's own hook out of the store) and on a
    hosted runner the same day (an elevated hook made the folder; the ordinary session could not
    open calls.jsonl).

    An explicit, inheritable entry for the user's own SID keeps them in whoever owns the file. It
    grants nothing new: the folder is theirs. Existing files get it too (/T), which repairs a
    folder an elevated run already wrote. ONE rule, called by state.secure_dir, by the call log
    and by the hook. Best-effort and silent; once per folder per process."""
    if sys.platform != "win32":
        return
    key = str(folder)
    if key in _owner_let_in:
        return
    _owner_let_in.add(key)
    try:
        me = current_user_sid()
        if not me:
            return
        _owner, aces, _reparse = read_security(key)
        if aces is not None and any(
                sid == me and typ == 0 and (mask & _FULL) == _FULL
                and (flags & _INHERITS) == _INHERITS and not flags & _INHERIT_ONLY
                for typ, flags, mask, sid in aces):
            return
        icacls = system_program("icacls.exe")
        if not icacls:
            return
        import subprocess
        subprocess.run([icacls, key, "/grant", f"*{me}:(OI)(CI)F", "/T", "/C", "/Q"],
                       capture_output=True, timeout=60)
    except Exception:                                     # noqa: BLE001 - the write surfaces real trouble
        return


def problems(path: Path) -> list[str]:
    """`judge` over the file AND its folder, for a Windows trust file; reads failing are problems."""
    out: list[str] = []
    for label, target in (("the file", path), ("its folder", path.parent)):
        try:
            owner, aces, reparse = read_security(str(target))
        except OSError as exc:
            out.append(f"{label} cannot be checked ({exc.strerror or exc})")
            continue
        out += [f"{label}: {p}" for p in judge(owner, aces, reparse)]
    return out
