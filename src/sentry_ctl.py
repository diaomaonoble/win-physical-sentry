# -*- coding: utf-8 -*-
"""CLI controller & BitLocker/hardware self-check doctor for Win Physical Sentry."""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import winreg
from pathlib import Path

BASE_DIR = Path(os.environ.get("WIN_SENTRY_HOME") or Path(__file__).resolve().parent.parent)
STATE_FILE = BASE_DIR / "state.json"
CMD_FILE = BASE_DIR / "command.json"
TOKEN_FILE = BASE_DIR / ".control_token"
CONFIG_FILE = BASE_DIR / "config.json"


def _ensure_control_token() -> str:
    if TOKEN_FILE.is_file() and not TOKEN_FILE.is_symlink():
        tok = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if len(tok) >= 16:
            return tok
    tok = secrets.token_hex(32)
    TOKEN_FILE.write_text(tok, encoding="utf-8")
    return tok


def read_state() -> dict:
    if not STATE_FILE.is_file():
        return {"alive": False, "healthy": False, "error": "state.json not found"}
    data = json.loads(STATE_FILE.read_text(encoding="utf-8-sig"))
    age = time.time() - float(data.get("updated_at", 0))
    data["heartbeat_age_sec"] = round(age, 1)
    data["healthy"] = bool(data.get("alive")) and age < 20.0
    return data


def send_cmd(action: str, source: str = "cli") -> dict:
    tok = _ensure_control_token()
    payload = {
        "action": action,
        "source": source,
        "token": tok,
        "ts": time.time(),
    }
    tmp = CMD_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, CMD_FILE)
    time.sleep(1.0)
    return read_state()


def run_doctor() -> None:
    """Audit host readiness: BitLocker pre-boot PIN policy, hibernation, C: free space, Raw Input devices."""
    print("=== Win Physical Sentry Host Doctor ===")
    print(f"Home dir       : {BASE_DIR}")
    print(f"Config present : {CONFIG_FILE.is_file()}")

    # 1. BitLocker FVE policy check
    fve: dict[str, object] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\FVE") as k:
            for name in ("UseAdvancedStartup", "UseTPMPIN", "UseEnhancedPin", "MinimumPIN"):
                try:
                    val, _ = winreg.QueryValueEx(k, name)
                    fve[name] = val
                except OSError:
                    pass
    except OSError:
        pass
    pin_required = (fve.get("UseTPMPIN") == 1 or fve.get("UseTPMPIN") == 2)
    print(f"BitLocker FVE  : {fve if fve else 'No FVE GPO detected (check manage-bde -protectors -get C:)'}")
    if not pin_required:
        print("  [WARN] Pre-boot BitLocker TPM+PIN policy not detected! Pure TPM without PIN is weaker against physical theft.")
        print("         Strongly recommended: set a 10+ digit BitLocker pre-boot PIN and BACK UP the 48-digit recovery key offline!")

    # 2. Fast Startup & Hibernate file
    hiberboot = None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power") as k:
            hiberboot, _ = winreg.QueryValueEx(k, "HiberbootEnabled")
    except OSError:
        pass
    hib_exists = Path(r"C:\hiberfil.sys").exists()
    free_gb = round(shutil.disk_usage("C:\\").free / (1024 ** 3), 2)
    print(f"Hibernate file : C:\\hiberfil.sys exists={hib_exists} | C: free={free_gb} GB | HiberbootEnabled={hiberboot}")
    if not hib_exists:
        print("  [WARN] Hibernation appears disabled. Run 'powercfg /h on' (as Admin) for BitLocker hibernate escalation.")
    if free_gb < 15.0:
        print("  [WARN] Less than 15 GB free on C:. Hibernation may fail.")

    # 3. Raw Input device enumeration
    user32 = ctypes.windll.user32

    class RAWINPUTDEVICELIST(ctypes.Structure):
        _fields_ = [("hDevice", wt.HANDLE), ("dwType", wt.DWORD)]

    num = wt.UINT(0)
    user32.GetRawInputDeviceList(None, ctypes.byref(num), ctypes.sizeof(RAWINPUTDEVICELIST))
    arr = (RAWINPUTDEVICELIST * num.value)()
    user32.GetRawInputDeviceList(arr, ctypes.byref(num), ctypes.sizeof(RAWINPUTDEVICELIST))
    mice = sum(1 for d in arr if d.dwType == 0)
    kbds = sum(1 for d in arr if d.dwType == 1)
    print(f"Raw Input HIDs : {mice} mouse interfaces, {kbds} keyboard interfaces detected")

    # 4. Daemon status
    st = read_state()
    print(f"Daemon status  : healthy={st.get('healthy')} mode={st.get('mode')} locked={st.get('is_locked')} pid={st.get('pid')}")


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: sentry_ctl.py [status|doctor|arm_b|arm_a|disarm|ack|ack_disarm|lock_now|test_alarm|stop]")
        sys.exit(1)
    act = sys.argv[1].lower().replace("-", "_")
    src = sys.argv[2] if len(sys.argv) > 2 else "cli"
    if act == "status":
        print(json.dumps(read_state(), ensure_ascii=False, indent=2))
    elif act == "doctor":
        run_doctor()
    elif act in ("arm_b", "arm_a", "disarm", "ack", "ack_disarm", "lock_now", "test_alarm", "stop"):
        print(json.dumps(send_cmd(act, src), ensure_ascii=False, indent=2))
    else:
        print(f"Unknown action: {act}")
        sys.exit(2)


if __name__ == "__main__":
    main()
