# -*- coding: utf-8 -*-
"""Install zero-console Windows Startup launcher for Win Physical Sentry.

Verifies the selected pythonw.exe has PE Subsystem == 2 (Windows GUI) to avoid
fake CUI pythonw shims (such as certain uv venv shims) that flash black console
windows on login.
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DAEMON_SCRIPT = BASE_DIR / "src" / "sentry_daemon.py"
LOCAL_VBS = BASE_DIR / "start_sentry.vbs"
STARTUP_DIR = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
STARTUP_VBS = STARTUP_DIR / "WinPhysicalSentry.vbs"


def get_pe_subsystem(exe_path: Path) -> int:
    """Return Windows PE OptionalHeader Subsystem (2=GUI, 3=CUI, -1=unknown)."""
    try:
        with exe_path.open("rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return -1
            pe_offset = struct.unpack_from("<I", dos, 60)[0]
            f.seek(pe_offset)
            sig = f.read(4)
            if sig != b"PE\x00\x00":
                return -1
            f.seek(pe_offset + 24)
            magic = struct.unpack("<H", f.read(2))[0]
            # Subsystem offset in OptionalHeader: 68 for both PE32 and PE32+
            if magic not in (0x10B, 0x20B):
                return -1
            f.seek(pe_offset + 24 + 68)
            return struct.unpack("<H", f.read(2))[0]
    except Exception:
        return -1


def find_true_gui_pythonw() -> Path:
    candidates: list[Path] = []
    cur = Path(sys.executable).resolve()
    candidates.append(cur.with_name("pythonw.exe"))
    if getattr(sys, "base_prefix", None):
        candidates.append(Path(sys.base_prefix) / "pythonw.exe")
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        py_root = Path(local_app) / "Programs" / "Python"
        if py_root.is_dir():
            for p in sorted(py_root.glob("Python3*/pythonw.exe"), reverse=True):
                candidates.append(p)
    for cand in candidates:
        if cand.is_file() and get_pe_subsystem(cand) == 2:
            return cand
    # Fallback to current executable (wrapped inside VBS window style 0)
    return cur


def main() -> None:
    if not DAEMON_SCRIPT.is_file():
        raise SystemExit(f"Daemon script not found: {DAEMON_SCRIPT}")

    py_exe = find_true_gui_pythonw()
    subsys = get_pe_subsystem(py_exe)
    print(f"Selected interpreter: {py_exe} (PE subsystem={subsys}, 2=True GUI)")

    vbs_content = (
        "' Win Physical Sentry Autostart Wrapper (Zero Console Window, default mode=OFF)\r\n"
        'Set WshShell = CreateObject("WScript.Shell")\r\n'
        f'WshShell.Run """{py_exe}"" -B ""{DAEMON_SCRIPT}""", 0, False\r\n'
    )
    # UTF-16LE with BOM ensures wscript.exe handles non-ASCII paths cleanly
    raw_bytes = b"\xff\xfe" + vbs_content.encode("utf-16-le")
    LOCAL_VBS.write_bytes(raw_bytes)
    print(f"Wrote local launcher : {LOCAL_VBS}")

    if STARTUP_DIR.is_dir():
        shutil.copy2(LOCAL_VBS, STARTUP_VBS)
        print(f"Installed Startup VBS: {STARTUP_VBS}")
    else:
        print(f"[WARN] Startup directory not found: {STARTUP_DIR}")


if __name__ == "__main__":
    main()
