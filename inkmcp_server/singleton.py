# SPDX-License-Identifier: GPL-3.0-or-later
"""Clean up orphan InkMCP server instances (Windows) and log every start and exit.

Claude Desktop may legitimately run more than one instance of the server at the
same time, so an instance is terminated only when it is an *orphan*: one of the
processes that started it (its "ancestors", up to Claude Desktop) no longer
exists. Every process is identified by PID *and* creation time, so a reused PID
is never mistaken for the original process.

Registry: %LOCALAPPDATA%\\inkmcp\\server.json (live instances).
Log:      %LOCALAPPDATA%\\inkmcp\\server.log (starts, terminations, exits).
"""

import atexit
import json
import os
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "inkmcp"
REGISTRY = BASE / "server.json"
LOGFILE = BASE / "server.log"
LOG_MAX = 256 * 1024          # bytes; the log is cut in half beyond this size
MAX_ANCESTORS = 6             # how far up the parent chain to record
TOP_PROCESS = "claude.exe"    # the walk stops after Claude Desktop

_registered: tuple[int, int] | None = None


def log(msg: str) -> None:
    """Append one line to the log (never raises)."""
    try:
        BASE.mkdir(parents=True, exist_ok=True)
        if LOGFILE.exists() and LOGFILE.stat().st_size > LOG_MAX:
            data = LOGFILE.read_bytes()[-LOG_MAX // 2:]
            LOGFILE.write_bytes(data[data.find(b"\n") + 1:])
        with LOGFILE.open("a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} pid {os.getpid()}: {msg}\n")
    except OSError:
        pass


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _STILL_ACTIVE = 259
    _TH32CS_SNAPPROCESS = 0x00000002
    _INVALID_HANDLE = wintypes.HANDLE(-1).value

    class _FILETIME(ctypes.Structure):
        _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(_FILETIME)] * 4
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]

    def _creation_time(pid: int) -> int | None:
        """Creation time of a running process, or None if it does not run (any more)."""
        h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            code = wintypes.DWORD()
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
                return None
            c, e, k, u = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
                return None
            return (c.hi << 32) | c.lo
        finally:
            _k32.CloseHandle(h)

    def _process_table() -> dict[int, tuple[int, str]]:
        """pid -> (parent pid, executable name) for every process."""
        table: dict[int, tuple[int, str]] = {}
        snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snap or snap == _INVALID_HANDLE:
            return table
        try:
            e = _PROCESSENTRY32W()
            e.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = _k32.Process32FirstW(snap, ctypes.byref(e))
            while ok:
                table[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
                ok = _k32.Process32NextW(snap, ctypes.byref(e))
        finally:
            _k32.CloseHandle(snap)
        return table

    def _ancestors(pid: int, created: int) -> list[list]:
        """[[pid, creation time, name], ...] from the parent up to Claude Desktop."""
        table = _process_table()
        chain: list[list] = []
        child_created = created
        while len(chain) < MAX_ANCESTORS and pid in table:
            ppid, _ = table[pid]
            if ppid in (0, 4) or ppid not in table:
                break
            pc = _creation_time(ppid)
            if pc is None or pc > child_created:   # parent gone, PID reused by a newer process
                break
            name = table[ppid][1]
            chain.append([ppid, pc, name])
            if name.lower() == TOP_PROCESS:
                break
            pid, child_created = ppid, pc
        return chain

    def _terminate(pid: int, created: int) -> bool:
        h = _k32.OpenProcess(_PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        try:
            c, e, k, u = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
                return False
            if ((c.hi << 32) | c.lo) != created:
                return False  # PID reused by another process: leave it alone
            return bool(_k32.TerminateProcess(h, 1))
        finally:
            _k32.CloseHandle(h)


def _load() -> list[dict]:
    try:
        data = json.loads(REGISTRY.read_text(encoding="utf-8"))
        return [i for i in data.get("instances", []) if isinstance(i, dict)]
    except (OSError, ValueError, AttributeError):
        return []


def _save(instances: list[dict]) -> None:
    BASE.mkdir(parents=True, exist_ok=True)
    tmp = REGISTRY.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"instances": instances}, indent=1), encoding="utf-8")
    os.replace(tmp, REGISTRY)


def _unregister() -> None:
    if _registered is None:
        return
    try:
        _save([i for i in _load() if (i.get("pid"), i.get("created")) != _registered])
    except OSError:
        pass


def claim() -> str:
    """Terminate orphan instances, register this one, return a summary line."""
    global _registered
    if sys.platform != "win32":
        return "singleton: not on Windows, skipped"
    me = os.getpid()
    my_created = _creation_time(me)
    keep: list[dict] = []
    killed: list[int] = []
    try:
        for inst in _load():
            pid, created = inst.get("pid"), inst.get("created")
            if not isinstance(pid, int) or not isinstance(created, int) or pid == me:
                continue
            if _creation_time(pid) != created:
                continue                      # no longer running: drop it
            ancestors = inst.get("ancestors") or []
            orphan = any(_creation_time(a[0]) != a[1] for a in ancestors)
            if orphan:
                if _terminate(pid, created):
                    killed.append(pid)
                    log(f"terminated orphan instance pid {pid} (an ancestor has exited)")
                continue
            keep.append(inst)                 # legitimate concurrent instance
        if my_created is not None:
            chain = _ancestors(me, my_created)
            keep.append({"pid": me, "created": my_created, "ancestors": chain})
            _save(keep)
            _registered = (me, my_created)
            atexit.register(_unregister)
            log("start; ancestors: " + " <- ".join(f"{a[2]}({a[0]})" for a in chain)
                + f"; other live instances: {len(keep) - 1}")
    except OSError as e:
        log(f"registry error: {e}")
    if killed:
        return f"singleton: terminated orphan instance(s) {killed}"
    return f"singleton: {len(keep) - 1 if keep else 0} other live instance(s), none orphan"
