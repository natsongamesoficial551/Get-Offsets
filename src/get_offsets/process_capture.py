"""Opt-in Windows diagnostics through documented APIs, without elevation or injection."""

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path

from .workspace import Workspace


def parse_address(address: int | str, size: int) -> int:
    if type(size) is not int or not 1 <= size <= 4096:
        raise ValueError("Read size must be 1..4096 bytes")
    if isinstance(address, str):
        text = address.strip()
        try:
            address = int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError as exc:
            raise ValueError("Address must be a decimal integer or hexadecimal string such as 0x1234") from exc
    if type(address) is not int or not 0 <= address < 2**64 or address + size > 2**64:
        raise ValueError("Read range must fit unsigned 64-bit address space")
    return address


def read_memory(pid: int, address: int | str, size: int = 64) -> dict:
    """Read a bounded live address range without writing, injecting or changing privileges."""
    value = parse_address(address, size)
    if type(pid) is not int or not 0 < pid < 2**32 or pid == os.getpid():
        raise ValueError("Provide a target PID different from the MCP server")
    if sys.platform != "win32":
        return {"status": "unsupported_platform", "required": "Windows"}
    if value + size > 2 ** (ctypes.sizeof(ctypes.c_void_p) * 8):
        raise ValueError("Address is outside this reader's pointer width")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel.ReadProcessMemory.restype = wintypes.BOOL
    identity = {"pid": pid, "runtime_va": value, "address_hex": hex(value), "requested_bytes": size}
    handle = kernel.OpenProcess(0x0010, False, pid)  # PROCESS_VM_READ only
    if not handle:
        error = ctypes.get_last_error()
        return {**identity, "status": "access_denied" if error == 5 else "open_process_failed",
                "bytes_read": 0, "hex": "", "complete": False, "win32_error": error,
                "message": ctypes.FormatError(error)}
    try:
        buffer, count = ctypes.create_string_buffer(size), ctypes.c_size_t()
        success = kernel.ReadProcessMemory(handle, ctypes.c_void_p(value), buffer,
                                            size, ctypes.byref(count))
        error = ctypes.get_last_error() if not success else 0
        n = min(count.value, size)
        complete = bool(success) and n == size
        return {**identity, "status": "read" if complete else "partial_read" if n else "read_failed",
                "bytes_read": n, "hex": buffer.raw[:n].hex(" "), "complete": complete,
                "win32_error": error, "message": ctypes.FormatError(error) if error else "",
                "read_at_utc": datetime.now(UTC).isoformat(), "layout_semantics_validated": False,
                "note": "Live bytes at the supplied address; not proof of a game field or a stable pointer"}
    finally:
        kernel.CloseHandle(handle)


def list_processes(name_filter: str) -> dict:
    if sys.platform != "win32":
        return {"status": "unsupported_platform", "required": "Windows"}
    if not 2 <= len(name_filter.strip()) <= 100:
        raise ValueError("Provide a process name filter with 2..100 characters")

    class Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD),
                    ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t),
                    ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", wintypes.LONG),
                    ("flags", wintypes.DWORD), ("name", wintypes.WCHAR * 260)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.CreateToolhelp32Snapshot(2, 0)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    records, entry = [], Entry()
    entry.size = ctypes.sizeof(entry)
    try:
        more = kernel.Process32FirstW(handle, ctypes.byref(entry))
        while more:
            if name_filter.casefold() in entry.name.casefold():
                records.append({"pid": entry.pid, "name": entry.name, "parent_pid": entry.parent})
            more = kernel.Process32NextW(handle, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(handle)
    return {"status": "listed", "processes": records, "access_guaranteed": False}


def worker_main(arguments: list[str]) -> None:
    """Runs in a separate process so the parent can enforce time/output limits."""
    if sys.platform != "win32":
        print(json.dumps({"status": "unsupported_platform"}))
        return
    import msvcrt
    pid, output, full = int(arguments[0]), Path(arguments[1]), arguments[2] == "full"
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    dbghelp = ctypes.WinDLL(str(Path(os.environ["SystemRoot"]) / "System32" / "dbghelp.dll"),
                              use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                 wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE,
                                        wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    dbghelp.MiniDumpWriteDump.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x0400 | 0x0010, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        print(json.dumps({"status": "access_denied" if error == 5 else "open_process_failed",
                          "win32_error": error, "message": ctypes.FormatError(error)}))
        return
    try:
        image, length = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(length))
        # Full memory is optional. Normal dumps include only a subset of process memory.
        flags = 0x0800 | 0x1000 | (0x0002 | 0x20000 if full else 0)
        with output.open("xb") as stream:
            success = dbghelp.MiniDumpWriteDump(handle, pid, msvcrt.get_osfhandle(stream.fileno()),
                                                 flags, None, None, None)
            error = ctypes.get_last_error() if not success else 0
        print(json.dumps({"status": "captured" if success else "dump_failed", "pid": pid,
                          "image": image.value, "flags": flags, "win32_error": error,
                          "message": ctypes.FormatError(error) if error else ""}))
    finally:
        kernel.CloseHandle(handle)


def capture(ws: Workspace, pid: int, full_memory: bool = False,
            max_megabytes: int = 128, timeout_seconds: int = 30) -> dict:
    if sys.platform != "win32":
        return {"status": "unsupported_platform", "required": "Windows"}
    if type(pid) is not int or not 0 < pid < 2**32 or pid == os.getpid():
        raise ValueError("Provide a target PID different from the MCP server")
    if not 1 <= max_megabytes <= 512 or not 1 <= timeout_seconds <= 120:
        raise ValueError("Limits: 1..512 MiB, 1..120 seconds")
    maximum = min(ws.max_bytes, max_megabytes * 1024 * 1024)
    if shutil.disk_usage(ws.root).free < maximum * 2:
        return {"status": "insufficient_disk_space", "required_free_bytes": maximum * 2}
    output = ws.new_directory()
    dump = output / "process.dmp"
    command = [sys.executable]
    if not getattr(sys, "frozen", False):
        command += ["-m", "get_offsets.server"]
    command += ["--capture-worker", str(pid), str(dump), "full" if full_memory else "normal"]
    started = time.monotonic()
    reason = None
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace") as process:
        while process.poll() is None:
            if dump.exists() and dump.stat().st_size > maximum:
                reason = "size_limit_exceeded"
            elif time.monotonic() - started > timeout_seconds:
                reason = "capture_timeout"
            if reason:
                process.kill()  # Only our diagnostic worker, never the target process.
                break
            time.sleep(0.02)
        stdout, stderr = process.communicate(timeout=10)
    try:
        detail = json.loads(stdout) if stdout.strip() else {"status": "worker_failed"}
    except ValueError:
        detail = {"status": "worker_failed"}
    if reason:
        detail["status"] = reason
    if dump.exists() and dump.stat().st_size > maximum:
        detail["status"] = "size_limit_exceeded"
    if detail["status"] != "captured" and dump.exists():
        # Fresh file created in this capture's UUID directory; no input artifact is removed.
        dump.unlink()
    manifest = {"schema_version": 1, **detail, "pid": pid, "full_memory_requested": full_memory,
                "captured_at_utc": datetime.now(UTC).isoformat(),
                "max_bytes": maximum, "runtime_validated": False,
                "note": "Snapshot only; no object fields or stable pointer chains are identified",
                "limits": "Worker monitored for size/time; invalid partial dumps are discarded",
                "worker_error": stderr[-1000:] if detail["status"] == "worker_failed" else None}
    if detail["status"] == "captured":
        manifest["dump"] = ws.evidence(ws.relative(dump))
    (output / "capture.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {**manifest, "manifest": ws.relative(output / "capture.json")}
