# -*- coding: utf-8 -*-
"""Win Physical Sentry Daemon v2.0 (Iron-Curtain Edition) — Hardened, Zero-Dependency Guard.

Defends a Windows 10/11 workstation against unauthorized physical tampering while
keeping background AI agents, servers, proxies, and remote tunnels alive.

v2.0 Iron-Curtain Security & Engineering Design:
  1. Hardware-level Raw Input (WM_INPUT / RIDEV_INPUTSINK):
     - Strictly ignores software-injected input (hDevice == 0, e.g. SendInput/automation)
       and configurable virtual HID drivers (HIDCLASS, RDP, ROOT#).
     - Sliding-window debounce (default >= 40px within 2.0s) eliminates micro-jitter.
  2. Active 250ms Blackout Jammer + 0-Pixel Full-Screen Blackout Curtain:
     - During active alarm countdown, continuously suppresses monitor wakeups every 250ms
       (SC_MONITORPOWER = 2) and instantaneously on Display 0->1 events so an intruder
       cannot see the lock screen / PIN box during the confirmation window.
     - Pre-arms a topmost, unclosable pure-black window covering all monitors on the
       Default desktop while in Mode B or active alarm: even if an intruder knows the
       4-digit Windows login PIN and blind-types it, 0 pixels of the desktop are exposed
       before instant LockWorkStation() kicks them back within <100ms.
  3. Zero-Grace-Period Unlock Breach Detection + Fast 60s BitLocker Escalation:
     - WTS_SESSION_UNLOCK & USB volume insertions bypass any grace period.
     - An unauthorized unlock in Mode B proves the Windows login PIN is compromised and
       compresses the BitLocker hibernation countdown to 60s (configurable).
  4. Tamper-resistant local control plane:
     - Rejects symlinks / NTFS reparse points on command.json & state.json.
     - Enforces <= 8 KB command payload cap, strict action allowlist (incl. ack_disarm),
       and constant-time HMAC .control_token verification.
  5. Safe BitLocker Pre-Boot PIN Hibernation Escalation:
     - Wall-clock jump guard (>= 25s elapsed proves hibernation succeeded & resumed,
       never misfires fallback shutdown /s on resume!).
"""
from __future__ import annotations

import collections
import ctypes
import ctypes.wintypes as wt
import datetime
import hmac
import json
import os
import secrets
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Deque, Optional

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

BASE_DIR = Path(os.environ.get("WIN_SENTRY_HOME") or Path(__file__).resolve().parent.parent)
SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import notifiers  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
MAX_CMD_BYTES = 8192
ALLOWED_ACTIONS = frozenset({"ack", "ack_disarm", "arm_b", "arm_a", "disarm", "lock_now", "test_alarm", "stop"})

DEFAULT_CONFIG: dict[str, Any] = {
    "default_mode": "OFF",
    "escalation_timeout_sec": 600,
    "breach_unlock_escalation_sec": 60,
    "blackout_jam_interval_sec": 0.25,
    "enable_blackout_curtain": True,
    "allow_hibernate_escalation": True,
    "fallback_shutdown_on_hibernate_fail": True,
    "mouse_window_sec": 2.0,
    "mouse_delta_threshold": 40,
    "display_cooldown_sec": 15.0,
    "display_wake_confirm_sec": 2.5,
    "alarm_cooldown_sec": 15.0,
    "require_control_token": True,
    "virtual_hid_substrings": [
        "HID#HIDCLASS",
        "ROOT#",
        "RDP_",
        "TERMINAL",
        "SWD#",
    ],
    "ack_keywords": [
        "安全", "收到", "确认", "取消", "撤防", "是我", "解除", "ok", "ack", "safe", "cancel", "1",
    ],
    "notifiers": {},
}

# --- Win32 ABI Definitions (64-bit safe) ---
IS_WINDOWS = (os.name == "nt")
if IS_WINDOWS:
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    gdi32 = ctypes.windll.gdi32
    wtsapi32 = ctypes.windll.wtsapi32
else:
    user32 = kernel32 = gdi32 = wtsapi32 = None

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROCTYPE = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM) if IS_WINDOWS else None

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_INPUT = 0x00FF
WM_SYSCOMMAND = 0x0112
WM_POWERBROADCAST = 0x0218
WM_DEVICECHANGE = 0x0219
WM_WTSSESSION_CHANGE = 0x02B1
WM_APP_CURTAIN = 0x8001

SC_MONITORPOWER = 0xF170
PBT_POWERSETTINGCHANGE = 0x8013
DBT_DEVICEARRIVAL = 0x8000
DBT_DEVTYP_VOLUME = 0x00000002

WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8
NOTIFY_FOR_THIS_SESSION = 0

RIDEV_INPUTSINK = 0x00000100
RID_INPUT = 0x10000003
RIDI_DEVICENAME = 0x20000007
RIM_TYPEMOUSE = 0
RIM_TYPEKEYBOARD = 1
MOUSE_MOVE_ABSOLUTE = 0x01
RI_KEY_BREAK = 0x01

WS_POPUP = 0x80000000
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080
SW_HIDE = 0
SW_SHOWNOACTIVATE = 4
HWND_TOPMOST = wt.HWND(-1)
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
BLACK_BRUSH = 4

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


GUID_CONSOLE_DISPLAY_STATE = GUID(
    0x6FE69556, 0x704A, 0x47A0,
    (ctypes.c_ubyte * 8)(0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47),
)


class POWERBROADCAST_SETTING(ctypes.Structure):
    _fields_ = [
        ("PowerSetting", GUID),
        ("DataLength", wt.DWORD),
        ("Data", ctypes.c_ubyte * 1),
    ]


if IS_WINDOWS:
    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.UINT),
            ("style", wt.UINT),
            ("lpfnWndProc", WNDPROCTYPE),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wt.HINSTANCE),
            ("hIcon", wt.HICON),
            ("hCursor", wt.HANDLE),
            ("hbrBackground", wt.HBRUSH),
            ("lpszMenuName", wt.LPCWSTR),
            ("lpszClassName", wt.LPCWSTR),
            ("hIconSm", wt.HICON),
        ]


class RAWINPUTDEVICE(ctypes.Structure):
    _fields_ = [
        ("usUsagePage", wt.USHORT),
        ("usUsage", wt.USHORT),
        ("dwFlags", wt.DWORD),
        ("hwndTarget", wt.HWND),
    ]


class RAWINPUTHEADER(ctypes.Structure):
    _fields_ = [
        ("dwType", wt.DWORD),
        ("dwSize", wt.DWORD),
        ("hDevice", wt.HANDLE),
        ("wParam", WPARAM),
    ]


class RAWMOUSE_BUTTONS(ctypes.Structure):
    _fields_ = [
        ("usButtonFlags", wt.USHORT),
        ("usButtonData", wt.USHORT),
    ]


class RAWMOUSE_UNION(ctypes.Union):
    _fields_ = [
        ("ulButtons", wt.ULONG),
        ("buttons", RAWMOUSE_BUTTONS),
    ]


class RAWMOUSE(ctypes.Structure):
    _fields_ = [
        ("usFlags", wt.USHORT),
        ("u", RAWMOUSE_UNION),
        ("ulRawButtons", wt.ULONG),
        ("lLastX", wt.LONG),
        ("lLastY", wt.LONG),
        ("ulExtraInformation", wt.ULONG),
    ]


class RAWKEYBOARD(ctypes.Structure):
    _fields_ = [
        ("MakeCode", wt.USHORT),
        ("Flags", wt.USHORT),
        ("Reserved", wt.USHORT),
        ("VKey", wt.USHORT),
        ("Message", wt.UINT),
        ("ExtraInformation", wt.ULONG),
    ]


class RAWINPUT_DATA(ctypes.Union):
    _fields_ = [
        ("mouse", RAWMOUSE),
        ("keyboard", RAWKEYBOARD),
    ]


class RAWINPUT(ctypes.Structure):
    _fields_ = [
        ("header", RAWINPUTHEADER),
        ("data", RAWINPUT_DATA),
    ]


class DEV_BROADCAST_HDR(ctypes.Structure):
    _fields_ = [
        ("dbch_size", wt.DWORD),
        ("dbch_devicetype", wt.DWORD),
        ("dbch_reserved", wt.DWORD),
    ]


if IS_WINDOWS:
    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = wt.ATOM
    user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
    ]
    user32.CreateWindowExW.restype = wt.HWND
    user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wt.BOOL
    user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
    user32.SetWindowPos.restype = wt.BOOL
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wt.BOOL
    user32.RegisterRawInputDevices.argtypes = [ctypes.POINTER(RAWINPUTDEVICE), wt.UINT, wt.UINT]
    user32.RegisterRawInputDevices.restype = wt.BOOL
    user32.GetRawInputData.argtypes = [wt.HANDLE, wt.UINT, wt.LPVOID, ctypes.POINTER(wt.UINT), wt.UINT]
    user32.GetRawInputData.restype = wt.UINT
    user32.GetRawInputDeviceInfoW.argtypes = [wt.HANDLE, wt.UINT, wt.LPVOID, ctypes.POINTER(wt.UINT)]
    user32.GetRawInputDeviceInfoW.restype = wt.UINT
    user32.RegisterPowerSettingNotification.argtypes = [wt.HANDLE, ctypes.POINTER(GUID), wt.DWORD]
    user32.RegisterPowerSettingNotification.restype = wt.HANDLE
    user32.SendMessageTimeoutW.argtypes = [
        wt.HWND, wt.UINT, WPARAM, LPARAM, wt.UINT, wt.UINT, ctypes.POINTER(ctypes.c_size_t)
    ]
    user32.SendMessageTimeoutW.restype = LRESULT
    user32.LockWorkStation.argtypes = []
    user32.LockWorkStation.restype = wt.BOOL
    gdi32.GetStockObject.argtypes = [ctypes.c_int]
    gdi32.GetStockObject.restype = wt.HGDIOBJ
    wtsapi32.WTSRegisterSessionNotification.argtypes = [wt.HWND, wt.DWORD]
    wtsapi32.WTSRegisterSessionNotification.restype = wt.BOOL
    wtsapi32.WTSQuerySessionInformationW.argtypes = [
        wt.HANDLE, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.DWORD)
    ]
    wtsapi32.WTSQuerySessionInformationW.restype = wt.BOOL
    wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    kernel32.GetLogicalDrives.argtypes = []
    kernel32.GetLogicalDrives.restype = wt.DWORD
    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wt.HINSTANCE


def is_safe_ordinary_file(path: Path) -> bool:
    """Reject symlinks, NTFS junctions, and reparse points."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return True


def parse_wts_info_ex_64(raw: bytes) -> Optional[bool]:
    """Decode 64-bit Windows WTSINFOEXW raw buffer (offset 16 SessionFlags: 0=LOCKED, 1=UNLOCKED)."""
    if len(raw) < 20:
        return None
    level, _pad, _sid, _state, flags = struct.unpack_from("<IIIii", raw, 0)
    if level != 1:
        return None
    if flags == 0:
        return True
    if flags == 1:
        return False
    return None


def query_session_locked() -> Optional[bool]:
    if not IS_WINDOWS:
        return None
    buf = ctypes.c_void_p()
    ret_bytes = wt.DWORD()
    if wtsapi32.WTSQuerySessionInformationW(0, -1, 25, ctypes.byref(buf), ctypes.byref(ret_bytes)):
        try:
            if ret_bytes.value >= 20 and buf.value:
                return parse_wts_info_ex_64(ctypes.string_at(buf.value, 20))
        finally:
            wtsapi32.WTSFreeMemory(buf)
    return None


def get_drive_letters() -> list[str]:
    if not IS_WINDOWS:
        return []
    mask = kernel32.GetLogicalDrives()
    return [chr(65 + i) + ":" for i in range(26) if mask & (1 << i)]


def lock_and_blank_screen() -> None:
    if not IS_WINDOWS:
        return
    try:
        user32.LockWorkStation()
    except Exception:
        pass
    try:
        res = ctypes.c_size_t()
        user32.SendMessageTimeoutW(0xFFFF, WM_SYSCOMMAND, SC_MONITORPOWER, 2, 0x0002, 500, ctypes.byref(res))
    except Exception:
        pass


def blank_screen_only() -> None:
    if not IS_WINDOWS:
        return
    try:
        res = ctypes.c_size_t()
        user32.SendMessageTimeoutW(0xFFFF, WM_SYSCOMMAND, SC_MONITORPOWER, 2, 0x0002, 400, ctypes.byref(res))
    except Exception:
        pass


def execute_bitlocker_hibernate(
    reason: str,
    *,
    fallback_shutdown: bool = True,
    popen_fn: Any = subprocess.Popen,
    clock_fn: Any = time.time,
    log_fn: Any = None,
) -> str:
    """Execute BitLocker-enforced hibernation with wall-clock resume jump guard."""
    if log_fn:
        log_fn(f"CRITICAL: Executing BitLocker-enforced hibernation! reason={reason}")
    t0 = float(clock_fn())
    try:
        proc = popen_fn(
            ["shutdown", "/h"],
            creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        rc = proc.wait()
        elapsed = float(clock_fn()) - t0
        if log_fn:
            log_fn(f"shutdown /h finished rc={rc}, wall_elapsed={elapsed:.1f}s")
        if elapsed >= 25.0:
            if log_fn:
                log_fn("Wall-clock jump detected -> hibernation succeeded and resumed; skipping fallback.")
            return "hibernated_resumed"
        if rc == 0:
            return "hibernated_ok"
        if fallback_shutdown:
            if log_fn:
                log_fn(f"shutdown /h failed immediately (rc={rc}, elapsed={elapsed:.1f}s); falling back to shutdown /s /f /t 0")
            popen_fn(
                ["shutdown", "/s", "/f", "/t", "0"],
                creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return "fallback_shutdown"
        return "failed"
    except Exception as e:
        elapsed = float(clock_fn()) - t0
        if log_fn:
            log_fn(f"shutdown /h exception after {elapsed:.1f}s: {e}")
        if elapsed >= 25.0:
            return "hibernated_resumed"
        if fallback_shutdown and elapsed < 15.0:
            try:
                popen_fn(
                    ["shutdown", "/s", "/f", "/t", "0"],
                    creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return "fallback_shutdown"
            except Exception as e2:
                if log_fn:
                    log_fn(f"fallback shutdown failed: {e2}")
        return "failed"


def load_config(base_dir: Path) -> dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg_path = base_dir / "config.json"
    if cfg_path.is_file() and is_safe_ordinary_file(cfg_path):
        try:
            user_cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if isinstance(user_cfg, dict):
                for k, v in user_cfg.items():
                    if k in cfg:
                        cfg[k] = v
        except Exception:
            pass
    return cfg


class PhysicalSentry:
    def __init__(self, base_dir: Optional[Path] = None, config: Optional[dict[str, Any]] = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else BASE_DIR
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.base_dir / "state.json"
        self.cmd_file = self.base_dir / "command.json"
        self.log_file = self.base_dir / "sentry.log"
        self.pid_file = self.base_dir / "sentry.pid"
        self.token_file = self.base_dir / ".control_token"

        self.cfg = config if isinstance(config, dict) else load_config(self.base_dir)
        self.control_token = self._ensure_control_token()

        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.hwnd: Optional[int] = None
        self.curtain_hwnd: Optional[int] = None
        self._wndproc_ref = None
        self._curtain_wndproc_ref = None

        now = time.time()
        dm = str(self.cfg.get("default_mode", "OFF")).upper()
        self.mode: str = dm if dm in ("A", "B", "OFF") else "OFF"
        self.started_at: float = now
        self.armed_at: float = now
        self.last_screen_off_at: float = now
        self.grace_until: float = now + float(self.cfg.get("display_cooldown_sec", 15.0))
        self.display_state: int = 1
        self.display_wake_pending_ts: Optional[float] = None
        self.is_locked: bool = bool(query_session_locked())
        self.curtain_active: bool = False
        self.known_drives: set[str] = set(get_drive_letters())
        self.device_name_cache: dict[int, str] = {}
        self.mouse_samples: Deque[tuple[float, int]] = collections.deque(maxlen=512)

        self.alarm_active: bool = False
        self.alarm_id: Optional[str] = None
        self.alarm_dry_run: bool = False
        self.alarm_started_at: Optional[float] = None
        self.escalation_deadline_ts: Optional[float] = None
        self.alarm_reason: str = ""
        self.alarm_detail: str = ""
        self.pin_breach_detected: bool = False
        self.reminded_5m: bool = False
        self.reminded_1m: bool = False
        self.escalated: bool = False
        self.last_notify_results: dict[str, Any] = {}
        self.events: list[dict[str, Any]] = []
        self.stats = {
            "ai_injected_ignored": 0,
            "virtual_hid_ignored": 0,
            "micro_jitter_ignored": 0,
            "tamper_rejected": 0,
            "alarms_triggered": 0,
            "alarms_acked": 0,
            "blackout_jams_sent": 0,
        }

        self._load_persisted_state()
        self._append_event(
            "BOOT",
            f"Physical Sentry v2.0 online (mode={self.mode})",
            f"is_locked={self.is_locked}, escalation_timeout={self.cfg['escalation_timeout_sec']}s",
        )
        self._write_state()

    def _ensure_control_token(self) -> str:
        if self.token_file.is_file() and is_safe_ordinary_file(self.token_file):
            tok = self.token_file.read_text(encoding="utf-8").strip()
            if len(tok) >= 16:
                return tok
        tok = secrets.token_hex(32)
        self.token_file.write_text(tok, encoding="utf-8")
        return tok

    def _set_curtain(self, show: bool) -> None:
        if not self.cfg.get("enable_blackout_curtain", True):
            show = False
        with self.lock:
            self.curtain_active = bool(show)
            hwnd = self.hwnd
        if hwnd and IS_WINDOWS:
            user32.PostMessageW(hwnd, WM_APP_CURTAIN, 1 if show else 0, 0)

    def log(self, msg: str) -> None:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {notifiers.redact_secrets(msg)}\n"
        try:
            if self.log_file.exists() and self.log_file.stat().st_size > 2 * 1024 * 1024:
                bak = self.log_file.with_suffix(".log.old")
                if bak.exists():
                    bak.unlink()
                self.log_file.rename(bak)
            with self.log_file.open("a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass

    def _load_persisted_state(self) -> None:
        if self.state_file.is_file() and is_safe_ordinary_file(self.state_file):
            try:
                old = json.loads(self.state_file.read_text(encoding="utf-8-sig"))
                if isinstance(old, dict) and isinstance(old.get("events"), list):
                    self.events = old["events"][-30:]
            except Exception:
                pass

    def _append_event(self, kind: str, title: str, detail: str = "") -> None:
        ev = {
            "ts": time.time(),
            "time_str": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "kind": kind,
            "title": str(title)[:120],
            "detail": notifiers.redact_secrets(str(detail))[:240],
        }
        self.events.append(ev)
        if len(self.events) > 40:
            self.events = self.events[-40:]
        self.log(f"EVENT [{kind}] {ev['title']} | {ev['detail']}")

    def _write_state(self) -> None:
        if self.state_file.exists() and not is_safe_ordinary_file(self.state_file):
            self.log("SECURITY: Refusing to overwrite non-ordinary/symlink state.json")
            return
        with self.lock:
            now = time.time()
            rem = 0
            if self.alarm_active and self.escalation_deadline_ts:
                rem = max(0, int(round(self.escalation_deadline_ts - now)))
            data = {
                "version": "2.0-iron-curtain",
                "pid": os.getpid(),
                "alive": True,
                "updated_at": now,
                "updated_str": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "started_at": self.started_at,
                "mode": self.mode,
                "is_locked": self.is_locked,
                "curtain_active": self.curtain_active,
                "display_state": self.display_state,
                "known_drives": sorted(self.known_drives),
                "alarm_active": self.alarm_active,
                "alarm_id": self.alarm_id,
                "alarm_dry_run": self.alarm_dry_run,
                "alarm_started_at": self.alarm_started_at,
                "escalation_deadline_ts": self.escalation_deadline_ts,
                "escalation_remaining_sec": rem,
                "escalation_timeout_sec": int(self.cfg.get("escalation_timeout_sec", 600)),
                "pin_breach_detected": self.pin_breach_detected,
                "alarm_reason": self.alarm_reason,
                "alarm_detail": self.alarm_detail,
                "escalated": self.escalated,
                "last_notify_results": self.last_notify_results,
                "stats": dict(self.stats),
                "events": list(self.events[-20:]),
            }
        payload = json.dumps(data, ensure_ascii=False, indent=2)
        for attempt in range(4):
            try:
                tmp = self.state_file.with_suffix(".json.tmp")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, self.state_file)
                return
            except PermissionError:
                time.sleep(0.04 * (attempt + 1))
            except Exception as e:
                self.log(f"write_state error: {e}")
                return

    def _notify_async(self, title: str, body: str) -> None:
        cfg_notifiers = self.cfg.get("notifiers") or {}
        if not cfg_notifiers:
            return

        def _worker() -> None:
            res = notifiers.dispatch_alerts(cfg_notifiers, title, body)
            with self.lock:
                self.last_notify_results = {**res, "ts": time.time()}
            self.log(f"notify results: {res}")
            self._write_state()

        threading.Thread(target=_worker, daemon=True).start()

    def _is_virtual_hid(self, dev_name: str) -> bool:
        upper = dev_name.upper()
        subs = self.cfg.get("virtual_hid_substrings") or DEFAULT_CONFIG["virtual_hid_substrings"]
        return any(str(tok).upper() in upper for tok in subs if str(tok).strip())

    def _friendly_device_label(self, dev_name: str, dev_type: str) -> str:
        short = dev_name.split("#")[1] if "#" in dev_name else dev_name[:32]
        return f"Physical {dev_type} ({short})"

    def process_raw_event(
        self,
        *,
        hdevice: int,
        dev_type: int,
        dev_name: str,
        mouse_btn_flags: int = 0,
        mouse_flags: int = 0,
        dx: int = 0,
        dy: int = 0,
        kbd_flags: int = 0,
        kbd_vkey: int = 0,
        now: Optional[float] = None,
    ) -> str:
        """Pure-logic Raw Input classifier (directly testable in red-team suites)."""
        if self.mode == "OFF":
            return "ignored_off"
        if not hdevice:
            with self.lock:
                self.stats["ai_injected_ignored"] += 1
            return "ignored_ai_injected"
        if self._is_virtual_hid(dev_name):
            with self.lock:
                self.stats["virtual_hid_ignored"] += 1
            return "ignored_virtual_hid"

        ts = time.time() if now is None else float(now)
        if dev_type == RIM_TYPEMOUSE:
            if mouse_btn_flags & (0x0001 | 0x0004 | 0x0010 | 0x0040 | 0x0100):
                label = self._friendly_device_label(dev_name, "Mouse")
                self.trigger_alarm("Physical mouse button click detected", f"Device: {label}")
                return "alarm_mouse_click"
            if not (mouse_flags & MOUSE_MOVE_ABSOLUTE):
                dist = abs(int(dx)) + abs(int(dy))
                if dist > 0:
                    win_sec = float(self.cfg.get("mouse_window_sec", 2.0))
                    thresh = int(self.cfg.get("mouse_delta_threshold", 40))
                    label = None
                    with self.lock:
                        self.mouse_samples.append((ts, dist))
                        cutoff = ts - win_sec
                        while self.mouse_samples and self.mouse_samples[0][0] < cutoff:
                            self.mouse_samples.popleft()
                        total = sum(d for _, d in self.mouse_samples)
                        if total >= thresh:
                            self.mouse_samples.clear()
                            label = self._friendly_device_label(dev_name, "Mouse")
                        else:
                            self.stats["micro_jitter_ignored"] += 1
                    if label:
                        self.trigger_alarm(
                            "Sustained physical mouse/touchpad movement detected",
                            f"Device: {label} (cumulative >= {thresh}px in {win_sec}s)",
                        )
                        return "alarm_mouse_move"
                    return "ignored_micro_jitter"
            return "ignored_noop"

        if dev_type == RIM_TYPEKEYBOARD:
            is_down = (kbd_flags & RI_KEY_BREAK) == 0
            if is_down and 1 <= int(kbd_vkey) <= 254:
                label = self._friendly_device_label(dev_name, "Keyboard")
                self.trigger_alarm("Physical keyboard keypress detected", f"Device: {label} (VK={kbd_vkey})")
                return "alarm_keyboard"
        return "ignored_noop"

    def trigger_alarm(
        self,
        reason: str,
        detail: str,
        *,
        dry_run: bool = False,
        force_lock: bool = True,
        ignore_grace: bool = False,
        pin_breach: bool = False,
    ) -> None:
        now = time.time()
        escalated_to_breach = False
        breach_sec = max(15, int(self.cfg.get("breach_unlock_escalation_sec", 60)))
        with self.lock:
            if self.mode == "OFF" and not dry_run:
                return
            if not dry_run and not ignore_grace and now < self.grace_until and not self.alarm_active:
                self.log(f"Ignored trigger during grace period: {reason}")
                return

            if not dry_run:
                self._set_curtain(True)
                if force_lock:
                    threading.Thread(target=lock_and_blank_screen, daemon=True).start()
                    self.last_screen_off_at = now

            if self.alarm_active:
                if pin_breach and not self.pin_breach_detected:
                    self.pin_breach_detected = True
                    new_deadline = now + breach_sec
                    if not self.escalation_deadline_ts or new_deadline < self.escalation_deadline_ts:
                        self.escalation_deadline_ts = new_deadline
                    self.alarm_reason = reason
                    self.alarm_detail = detail
                    escalated_to_breach = True
                self._append_event("PIN_BREACH" if pin_breach else "INTRUSION_CONT", reason, detail)
                self._write_state()
                if escalated_to_breach and not dry_run:
                    self._notify_async(
                        "🆘 CRITICAL: Lock Screen PIN Breached!",
                        f"Workstation unlocked while armed in Mode B! Blackout curtain engaged & re-locked. BitLocker hibernation compressed to {breach_sec}s!",
                    )
                return

            timeout_sec = breach_sec if pin_breach else max(30, int(self.cfg.get("escalation_timeout_sec", 600)))
            self.alarm_active = True
            self.alarm_id = uuid.uuid4().hex[:10]
            self.alarm_dry_run = dry_run
            self.alarm_started_at = now
            self.escalation_deadline_ts = now + timeout_sec
            self.alarm_reason = reason
            self.alarm_detail = detail
            self.pin_breach_detected = pin_breach
            self.reminded_5m = False
            self.reminded_1m = False
            self.escalated = False
            self.stats["alarms_triggered"] += 1
            self._append_event("PIN_BREACH" if pin_breach else ("ALARM" if not dry_run else "TEST_ALARM"), reason, detail)

        self._write_state()
        title = "[DRY-RUN TEST] Win Physical Sentry Alert" if dry_run else ("🆘 CRITICAL: Lock Screen PIN Breached!" if pin_breach else "🚨 Win Physical Sentry Intrusion Alert")
        wait_txt = f"{breach_sec}s" if pin_breach else f"{max(1, round(int(self.cfg.get('escalation_timeout_sec', 600)) / 60))} min"
        body = (
            f"Time: {datetime.datetime.now().strftime('%H:%M:%S')}\n"
            f"Event: {reason}\n"
            f"Detail: {detail}\n"
            f"Action: Full-screen blackout curtain + 250ms display jammer + lock engaged.\n"
            f"Countdown: {wait_txt} until BitLocker-enforced hibernation (requires pre-boot PIN). Reply 'safe' or ACK to cancel."
        )
        self._notify_async(title, body)

    def acknowledge_alarm(self, source: str = "remote", also_disarm: bool = False) -> None:
        with self.lock:
            was_active = self.alarm_active
            was_dry = self.alarm_dry_run
            self.alarm_active = False
            self.alarm_id = None
            self.alarm_dry_run = False
            self.alarm_started_at = None
            self.escalation_deadline_ts = None
            self.alarm_reason = ""
            self.alarm_detail = ""
            self.pin_breach_detected = False
            self.reminded_5m = False
            self.reminded_1m = False
            self.grace_until = time.time() + float(self.cfg.get("alarm_cooldown_sec", 15.0))
            if also_disarm:
                old_mode = self.mode
                self.mode = "OFF"
                self._set_curtain(False)
                if was_active:
                    self.stats["alarms_acked"] += 1
                self._append_event("ACK_DISARM", f"Owner confirmed & disarmed ({old_mode} -> OFF, source={source})", "Escalation cancelled and blackout curtain lifted.")
            else:
                if was_active:
                    self.stats["alarms_acked"] += 1
                    self._append_event("ACK", f"Owner confirmed safe (source={source})", f"BitLocker escalation cancelled; mode={self.mode} remains armed.")
                self._set_curtain(self.mode == "B")
        self._write_state()
        if was_active and not was_dry:
            if also_disarm:
                self._notify_async("🔓 Win Physical Sentry Disarmed", f"Confirmed home via {source}. Escalation cancelled & switched to OFF.")
            else:
                self._notify_async("✅ Win Physical Sentry ACK", f"Confirmed safe via {source}. Escalation cancelled; mode={self.mode} remains active.")

    def set_mode(self, new_mode: str, source: str = "remote") -> None:
        if new_mode not in ("A", "B", "OFF"):
            return
        now = time.time()
        with self.lock:
            old_mode = self.mode
            self.mode = new_mode
            self.armed_at = now
            self.grace_until = now + float(self.cfg.get("display_cooldown_sec", 15.0))
            self.mouse_samples.clear()
            self.display_wake_pending_ts = None
            if new_mode == "OFF":
                self.alarm_active = False
                self.escalation_deadline_ts = None
                self.alarm_reason = ""
                self.alarm_detail = ""
                self.pin_breach_detected = False
                self._set_curtain(False)
            elif new_mode == "B":
                self._set_curtain(True)
            else:
                self._set_curtain(False)
            self._append_event("MODE", f"Mode changed: {old_mode} -> {new_mode}", f"source={source}")
        if new_mode == "B":
            lock_and_blank_screen()
            with self.lock:
                self.last_screen_off_at = time.time()
                self.is_locked = bool(query_session_locked())
        self._write_state()

    def process_command_file(self) -> tuple[bool, str]:
        if not self.cmd_file.exists():
            return False, "no_cmd"
        if not is_safe_ordinary_file(self.cmd_file):
            with self.lock:
                self.stats["tamper_rejected"] += 1
            self._append_event("SECURITY_TAMPER", "Rejected symlink/reparse command.json", "Anti-tamper guard blocked non-ordinary command file.")
            self._write_state()
            return False, "rejected_symlink"

        try:
            sz = self.cmd_file.stat().st_size
            if sz > MAX_CMD_BYTES:
                self.cmd_file.unlink(missing_ok=True)
                with self.lock:
                    self.stats["tamper_rejected"] += 1
                self._append_event("SECURITY_TAMPER", "Rejected oversized command.json", f"size={sz} > {MAX_CMD_BYTES}")
                self._write_state()
                return False, "rejected_oversized"
            raw = self.cmd_file.read_bytes()
            self.cmd_file.unlink(missing_ok=True)
            cmd_obj = json.loads(raw.decode("utf-8-sig"))
        except Exception as e:
            with self.lock:
                self.stats["tamper_rejected"] += 1
            self._append_event("SECURITY_TAMPER", "Rejected malformed command.json", str(e)[:120])
            self._write_state()
            return False, "rejected_malformed"

        if not isinstance(cmd_obj, dict):
            with self.lock:
                self.stats["tamper_rejected"] += 1
            self._append_event("SECURITY_TAMPER", "Rejected non-object command.json", "")
            self._write_state()
            return False, "rejected_non_dict"

        action = str(cmd_obj.get("action", "")).lower().strip()
        source = str(cmd_obj.get("source", "remote"))[:48]
        if action not in ALLOWED_ACTIONS:
            with self.lock:
                self.stats["tamper_rejected"] += 1
            self._append_event("SECURITY_TAMPER", "Rejected unknown command action", f"action={action[:40]}")
            self._write_state()
            return False, "rejected_unknown_action"

        if self.cfg.get("require_control_token", True):
            provided = str(cmd_obj.get("token") or "")
            if not provided or not hmac.compare_digest(provided, self.control_token):
                with self.lock:
                    self.stats["tamper_rejected"] += 1
                self._append_event("SECURITY_TAMPER", f"Unauthorized command blocked: {action}", f"source={source} failed control_token check")
                self._write_state()
                return False, "rejected_bad_token"

        self.log(f"Accepted command: action={action}, source={source}")
        if action == "ack":
            self.acknowledge_alarm(source=source, also_disarm=False)
        elif action == "ack_disarm":
            self.acknowledge_alarm(source=source, also_disarm=True)
        elif action == "arm_b":
            self.set_mode("B", source=source)
        elif action == "arm_a":
            self.set_mode("A", source=source)
        elif action == "disarm":
            self.set_mode("OFF", source=source)
        elif action == "lock_now":
            lock_and_blank_screen()
            with self.lock:
                self.last_screen_off_at = time.time()
                self.grace_until = time.time() + float(self.cfg.get("display_cooldown_sec", 15.0))
            self._append_event("LOCK", f"Manual remote lock (source={source})", "")
            self._write_state()
        elif action == "test_alarm":
            self.trigger_alarm(
                "Dry-run alarm test (will NOT hibernate or black out)",
                f"Initiated by {source}. ACK to clear.",
                dry_run=True,
                force_lock=False,
            )
        elif action == "stop":
            self._set_curtain(False)
            self._append_event("STOP", f"Sentry stopped by command (source={source})", "")
            self._write_state()
            self.stop_event.set()
            if self.hwnd and IS_WINDOWS:
                user32.PostMessageW(self.hwnd, WM_DESTROY, 0, 0)
        return True, f"ok:{action}"

    def _resolve_device_name(self, hdev: int) -> str:
        if hdev in self.device_name_cache:
            return self.device_name_cache[hdev]
        sz = wt.UINT(0)
        user32.GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, None, ctypes.byref(sz))
        if sz.value == 0:
            name = f"UNKNOWN_HANDLE_{hdev}"
        else:
            buf = ctypes.create_unicode_buffer(sz.value + 1)
            user32.GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, buf, ctypes.byref(sz))
            name = buf.value
        self.device_name_cache[hdev] = name
        return name

    def _handle_win32_raw_input(self, lparam: int) -> None:
        if self.mode == "OFF":
            return
        size = wt.UINT(0)
        user32.GetRawInputData(lparam, RID_INPUT, None, ctypes.byref(size), ctypes.sizeof(RAWINPUTHEADER))
        if size.value == 0 or size.value > 1024:
            return
        buf = ctypes.create_string_buffer(size.value)
        if user32.GetRawInputData(lparam, RID_INPUT, buf, ctypes.byref(size), ctypes.sizeof(RAWINPUTHEADER)) != size.value:
            return
        raw = ctypes.cast(buf, ctypes.POINTER(RAWINPUT)).contents
        hdev = int(raw.header.hDevice or 0)
        dev_name = self._resolve_device_name(hdev) if hdev else ""
        if raw.header.dwType == RIM_TYPEMOUSE:
            m = raw.data.mouse
            self.process_raw_event(
                hdevice=hdev,
                dev_type=RIM_TYPEMOUSE,
                dev_name=dev_name,
                mouse_btn_flags=int(m.u.buttons.usButtonFlags),
                mouse_flags=int(m.usFlags),
                dx=int(m.lLastX),
                dy=int(m.lLastY),
            )
        elif raw.header.dwType == RIM_TYPEKEYBOARD:
            k = raw.data.keyboard
            self.process_raw_event(
                hdevice=hdev,
                dev_type=RIM_TYPEKEYBOARD,
                dev_name=dev_name,
                kbd_flags=int(k.Flags),
                kbd_vkey=int(k.VKey),
            )

    def _curtain_wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        if msg == WM_CLOSE and self.curtain_active:
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _apply_curtain_ui(self, show: bool) -> None:
        ch = self.curtain_hwnd
        if not ch:
            return
        if show:
            vx = user32.GetSystemMetrics(SM_XVIRTUALSCREEN)
            vy = user32.GetSystemMetrics(SM_YVIRTUALSCREEN)
            vw = max(1920, user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
            vh = max(1080, user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
            user32.SetWindowPos(ch, HWND_TOPMOST, vx, vy, vw, vh, SWP_NOACTIVATE | SWP_SHOWWINDOW)
            user32.ShowWindow(ch, SW_SHOWNOACTIVATE)
        else:
            user32.ShowWindow(ch, SW_HIDE)

    def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        try:
            if msg == WM_APP_CURTAIN:
                self._apply_curtain_ui(bool(wparam))
                return 0
            elif msg == WM_INPUT:
                self._handle_win32_raw_input(lparam)
                return 0
            elif msg == WM_WTSSESSION_CHANGE:
                if wparam == WTS_SESSION_LOCK:
                    with self.lock:
                        self.is_locked = True
                        self.last_screen_off_at = time.time()
                    self._append_event("LOCK", "Workstation locked", "WTSSessionLock")
                    self._write_state()
                elif wparam == WTS_SESSION_UNLOCK:
                    with self.lock:
                        self.is_locked = False
                        cur_mode = self.mode
                    if cur_mode == "B":
                        self._apply_curtain_ui(True)
                        self.trigger_alarm(
                            "CRITICAL: Workstation unlocked while armed in Mode B!",
                            "Blackout curtain engaged & instant re-lock active; BitLocker escalation compressed to 60s.",
                            force_lock=True,
                            ignore_grace=True,
                            pin_breach=True,
                        )
                    else:
                        self._append_event("UNLOCK", "Workstation unlocked", f"mode={cur_mode}")
                        self._write_state()
                return 0
            elif msg == WM_POWERBROADCAST and wparam == PBT_POWERSETTINGCHANGE and lparam:
                ps = ctypes.cast(lparam, ctypes.POINTER(POWERBROADCAST_SETTING)).contents
                if (
                    ps.PowerSetting.Data1 == GUID_CONSOLE_DISPLAY_STATE.Data1
                    and ps.PowerSetting.Data2 == GUID_CONSOLE_DISPLAY_STATE.Data2
                ):
                    new_state = int(ps.Data[0])
                    now = time.time()
                    instant_jam = False
                    with self.lock:
                        old_state = self.display_state
                        self.display_state = new_state
                        if new_state == 0:
                            self.last_screen_off_at = now
                            self.display_wake_pending_ts = None
                        elif new_state == 1:
                            if self.alarm_active and not self.alarm_dry_run:
                                instant_jam = True
                            elif old_state == 0 and self.mode == "B" and self.is_locked:
                                if now >= self.grace_until and (now - self.last_screen_off_at) >= float(self.cfg.get("display_cooldown_sec", 15.0)):
                                    self.display_wake_pending_ts = now
                    if instant_jam:
                        threading.Thread(target=blank_screen_only, daemon=True).start()
                    self.log(f"Display state changed: {old_state} -> {new_state}")
                    self._write_state()
                return 1
            elif msg == WM_DEVICECHANGE and wparam == DBT_DEVICEARRIVAL and lparam:
                hdr = ctypes.cast(lparam, ctypes.POINTER(DEV_BROADCAST_HDR)).contents
                if hdr.dbch_devicetype == DBT_DEVTYP_VOLUME and self.mode != "OFF":
                    drives = set(get_drive_letters())
                    with self.lock:
                        added = sorted(drives - self.known_drives)
                        self.known_drives = drives
                    self.trigger_alarm(
                        "New USB/removable storage volume inserted!",
                        f"New drive(s): {', '.join(added) if added else 'external volume'}",
                        force_lock=True,
                        ignore_grace=True,
                    )
                return 1
            elif msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
        except Exception as e:
            self.log(f"wnd_proc error: {e}")
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _win32_message_loop(self) -> None:
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"WinPhysicalSentryCls_{os.getpid()}"
        self._wndproc_ref = WNDPROCTYPE(self._wnd_proc)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        if not user32.RegisterClassExW(ctypes.byref(wc)):
            self.log(f"RegisterClassExW failed: {ctypes.GetLastError()}")
            return

        hwnd = user32.CreateWindowExW(
            0, cls_name, "WinPhysicalSentryHidden", 0,
            0, 0, 0, 0, None, None, hinst, None,
        )
        if not hwnd:
            self.log(f"CreateWindowExW failed: {ctypes.GetLastError()}")
            return
        self.hwnd = hwnd

        c_cls = f"WinPhysicalSentryCurtainCls_{os.getpid()}"
        self._curtain_wndproc_ref = WNDPROCTYPE(self._curtain_wnd_proc)
        cwc = WNDCLASSEXW()
        cwc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        cwc.lpfnWndProc = self._curtain_wndproc_ref
        cwc.hInstance = hinst
        cwc.hbrBackground = gdi32.GetStockObject(BLACK_BRUSH)
        cwc.lpszClassName = c_cls
        if user32.RegisterClassExW(ctypes.byref(cwc)):
            ch = user32.CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                c_cls, "", WS_POPUP, 0, 0, 100, 100, None, None, hinst, None,
            )
            self.curtain_hwnd = ch
            if self.mode == "B":
                self._apply_curtain_ui(True)

        rids = (RAWINPUTDEVICE * 2)(
            RAWINPUTDEVICE(0x01, 0x02, RIDEV_INPUTSINK, hwnd),
            RAWINPUTDEVICE(0x01, 0x06, RIDEV_INPUTSINK, hwnd),
        )
        ok_rid = user32.RegisterRawInputDevices(rids, 2, ctypes.sizeof(RAWINPUTDEVICE))
        ok_wts = wtsapi32.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
        h_pwr = user32.RegisterPowerSettingNotification(hwnd, ctypes.byref(GUID_CONSOLE_DISPLAY_STATE), 0)
        self.log(f"Win32 hooks registered: hwnd={hwnd}, curtain={self.curtain_hwnd}, raw_input={ok_rid}, wts={ok_wts}, power={bool(h_pwr)}")

        msg = wt.MSG()
        while not self.stop_event.is_set():
            ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if ret <= 0:
                break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _blackout_jammer_loop(self) -> None:
        jam_iv = max(0.15, float(self.cfg.get("blackout_jam_interval_sec", 0.25)))
        while not self.stop_event.is_set():
            with self.lock:
                jam_on = self.alarm_active and not self.alarm_dry_run
                mode_b = (self.mode == "B")
            if jam_on:
                blank_screen_only()
                with self.lock:
                    self.stats["blackout_jams_sent"] += 1
                if mode_b and query_session_locked() is False:
                    self._set_curtain(True)
                    lock_and_blank_screen()
                time.sleep(jam_iv)
            else:
                time.sleep(0.2)

    def _supervisor_loop(self) -> None:
        last_reply_poll = 0.0
        last_state_flush = 0.0
        while not self.stop_event.is_set():
            now = time.time()
            try:
                self.process_command_file()

                locked = query_session_locked()
                if locked is not None:
                    with self.lock:
                        prev_locked = self.is_locked
                        self.is_locked = locked
                        cur_mode = self.mode
                    if cur_mode == "B" and not locked:
                        self._set_curtain(True)
                        if prev_locked:
                            self.trigger_alarm(
                                "CRITICAL: Workstation unlocked while armed in Mode B!",
                                "Session unlocked without disarm; enforcing blackout curtain & 60s BitLocker escalation.",
                                force_lock=True,
                                ignore_grace=True,
                                pin_breach=True,
                            )
                        else:
                            lock_and_blank_screen()

                wake_obs = False
                with self.lock:
                    if (
                        self.display_wake_pending_ts is not None
                        and self.mode == "B"
                        and self.is_locked
                        and self.display_state == 1
                        and not self.alarm_active
                        and (now - self.display_wake_pending_ts) >= float(self.cfg.get("display_wake_confirm_sec", 2.5))
                    ):
                        self.display_wake_pending_ts = None
                        wake_obs = True
                if wake_obs:
                    blank_screen_only()
                    with self.lock:
                        self.last_screen_off_at = time.time()
                    self._append_event(
                        "DISPLAY_WAKE",
                        "Display woke up with no physical HID activity",
                        "Re-blanked silently (no false BitLocker alarm triggered).",
                    )
                    self._write_state()

                if self.mode != "OFF":
                    cur_drives = set(get_drive_letters())
                    with self.lock:
                        added = sorted(cur_drives - self.known_drives)
                        self.known_drives = cur_drives
                    if added:
                        self.trigger_alarm(
                            "New USB/removable drive mounted!",
                            f"Added drive(s): {', '.join(added)}",
                            force_lock=True,
                            ignore_grace=True,
                        )

                with self.lock:
                    active = self.alarm_active
                    deadline = self.escalation_deadline_ts
                    started = self.alarm_started_at
                    dry_run = self.alarm_dry_run
                    rem5 = self.reminded_5m
                    rem1 = self.reminded_1m
                    escalated = self.escalated

                if active and deadline and started:
                    remaining = deadline - now

                    if now - last_reply_poll >= 5.0:
                        last_reply_poll = now
                        tg_cfg = (self.cfg.get("notifiers") or {}).get("telegram") or {}
                        if notifiers.poll_telegram_ack(tg_cfg, started, self.cfg.get("ack_keywords") or []):
                            self.acknowledge_alarm(source="telegram_reply", also_disarm=False)
                            continue

                    if remaining <= 300 and not rem5:
                        with self.lock:
                            self.reminded_5m = True
                        if not dry_run and remaining > 70:
                            self._notify_async("⚠️ Win Physical Sentry (5 min left)", "5 minutes until BitLocker hibernation! Reply 'safe' or ACK now if false alarm.")
                    if remaining <= 60 and not rem1:
                        with self.lock:
                            self.reminded_1m = True
                        if not dry_run and remaining > 10:
                            self._notify_async("🆘 Win Physical Sentry (60s left)", "Final warning: 60 seconds until BitLocker-enforced hibernation!")

                    if remaining <= 0 and not escalated:
                        with self.lock:
                            self.escalated = True
                            self.alarm_active = False
                            allow_hib = bool(self.cfg.get("allow_hibernate_escalation", True))
                            self._append_event(
                                "ESCALATED" if (not dry_run and allow_hib) else "TEST_ESCALATED",
                                "Unacknowledged alarm escalated to BitLocker hibernation" if (not dry_run and allow_hib) else "Countdown finished (dry-run or hibernate disabled)",
                                "Executing shutdown /h" if (not dry_run and allow_hib) else "No power action executed",
                            )
                        self._write_state()
                        if not dry_run and allow_hib:
                            self._notify_async("🔒 Win Physical Sentry Escalated", "No ACK received in time. Entering BitLocker-enforced hibernation (pre-boot PIN required on next boot).")
                            time.sleep(2.0)
                            execute_bitlocker_hibernate(
                                self.alarm_reason or "unacked_alarm",
                                fallback_shutdown=bool(self.cfg.get("fallback_shutdown_on_hibernate_fail", True)),
                                log_fn=self.log,
                            )

                interval = 1.0 if active else 5.0
                if now - last_state_flush >= interval:
                    last_state_flush = now
                    self._write_state()
            except Exception as e:
                self.log(f"supervisor_loop error: {e}")

            time.sleep(0.2)

    def run(self) -> None:
        self.pid_file.write_text(str(os.getpid()), encoding="utf-8")
        self.log(f"WinPhysicalSentry v2.0 starting pid={os.getpid()} mode={self.mode} is_locked={self.is_locked}")
        threading.Thread(target=self._supervisor_loop, daemon=True).start()
        threading.Thread(target=self._blackout_jammer_loop, daemon=True).start()
        try:
            self._win32_message_loop()
        finally:
            self.stop_event.set()
            try:
                if self.state_file.is_file() and is_safe_ordinary_file(self.state_file):
                    data = json.loads(self.state_file.read_text(encoding="utf-8"))
                    data["alive"] = False
                    self.state_file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass
            self.log("WinPhysicalSentry v2.0 stopped.")


def acquire_single_instance() -> bool:
    if not IS_WINDOWS:
        return True
    mutex = kernel32.CreateMutexW(None, False, "Global\\WinPhysicalSentry_v1")
    err = kernel32.GetLastError()
    return bool(mutex) and err != 183


if __name__ == "__main__":
    if not IS_WINDOWS:
        raise SystemExit("Win Physical Sentry requires Windows 10/11.")
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    if not acquire_single_instance():
        sys.exit(0)
    PhysicalSentry().run()
