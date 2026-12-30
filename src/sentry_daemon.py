# -*- coding: utf-8 -*-
"""Win Physical Sentry Daemon — Hardened, Zero-Dependency Windows Physical Intrusion Guard.

Defends a Windows 10/11 workstation against unauthorized physical tampering while
keeping background AI agents, servers, proxies, and remote tunnels alive.

Security & Engineering Design:
  1. Hardware-level Raw Input (WM_INPUT / RIDEV_INPUTSINK):
     - Strictly ignores software-injected input (hDevice == 0, e.g. SendInput/automation)
       and configurable virtual HID drivers (HIDCLASS, RDP, ROOT#).
     - Sliding-window debounce (default >= 40px within 2.0s) eliminates micro-jitter.
  2. Lock-screen defense-in-depth (Mode B):
     - Accurate 64-bit WTSSessionInfoEx decoding (offset 16 SessionFlags: 0=LOCK, 1=UNLOCK).
     - If unlocked while armed in Mode B, immediately triggers continuous 1s re-locking.
     - Monitors USB/removable logical drive insertions (WM_DEVICECHANGE + GetLogicalDrives).
     - Pure display-state 0->1 transitions without physical HID activity are logged and
       re-blanked silently (no false alarm on Windows 15-min idle/SPP power transitions).
  3. Tamper-resistant local control plane:
     - Rejects symlinks / NTFS reparse points on command.json & state.json.
     - Enforces <= 8 KB command payload cap & strict action allowlist.
     - Supports constant-time HMAC token verification (.control_token) to prevent
       local low-privilege processes from spoofing disarm/ack/stop.
  4. Unacknowledged alarm -> BitLocker pre-boot PIN escalation:
     - After escalation_timeout_sec (default 600s) without owner ACK, executes
       `shutdown /h` (hibernation -> enforces BitLocker TPM+PIN on next power-on).
     - Wall-clock jump guard (>= 25s elapsed proves hibernation succeeded & resumed,
       never misfires fallback `shutdown /s` on resume!).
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

# Guard null stdio under pythonw.exe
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
ALLOWED_ACTIONS = frozenset({"ack", "arm_b", "arm_a", "disarm", "lock_now", "test_alarm", "stop"})

DEFAULT_CONFIG: dict[str, Any] = {
    "default_mode": "OFF",
    "escalation_timeout_sec": 600,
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
    wtsapi32 = ctypes.windll.wtsapi32
else:
    user32 = kernel32 = wtsapi32 = None

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROCTYPE = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM) if IS_WINDOWS else None

WM_DESTROY = 0x0002
WM_INPUT = 0x00FF
WM_SYSCOMMAND = 0x0112
WM_POWERBROADCAST = 0x0218
WM_DEVICECHANGE = 0x0219
WM_WTSSESSION_CHANGE = 0x02B1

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

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# GUID_CONSOLE_DISPLAY_STATE {6FE69556-704A-47A0-8F24-C28D936FDA47}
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
    """Reject symlinks, NTFS junctions, and reparse points (prevents symlink swap attacks)."""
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
    """Decode 64-bit Windows WTSINFOEXW raw buffer (0=LOCKED, 1=UNLOCKED).

    64-bit layout:
      offset  0: DWORD Level (1)
      offset  4: 4-byte padding (union Data aligns on 8 bytes due to LARGE_INTEGER)
      offset  8: ULONG SessionId
      offset 12: WTS_CONNECTSTATE_CLASS SessionState
      offset 16: LONG SessionFlags (0=WTS_SESSIONSTATE_LOCK, 1=WTS_SESSIONSTATE_UNLOCK)
    """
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
        user32.SendMessageTimeoutW(0xFFFF, WM_SYSCOMMAND, SC_MONITORPOWER, 2, 0x0002, 800, ctypes.byref(res))
    except Exception:
        pass


def blank_screen_only() -> None:
    if not IS_WINDOWS:
        return
    try:
        res = ctypes.c_size_t()
        user32.SendMessageTimeoutW(0xFFFF, WM_SYSCOMMAND, SC_MONITORPOWER, 2, 0x0002, 800, ctypes.byref(res))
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
    """Execute BitLocker-enforced hibernation with wall-clock resume jump guard.

    Returns one of: 'hibernated_resumed', 'hibernated_ok', 'fallback_shutdown', 'failed'.
    CRITICAL: When Windows hibernates, the process freezes and wakes up minutes/hours later.
    A wall-clock jump (>= 25s) proves hibernation SUCCEEDED — NEVER trigger fallback shutdown!
    """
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
        self._wndproc_ref = None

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
        }

        self._load_persisted_state()
        self._append_event(
            "BOOT",
            f"Physical Sentry online (mode={self.mode})",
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
                if isinstance(old, dict):
                    if isinstance(old.get("events"), list):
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
                "pid": os.getpid(),
                "alive": True,
                "updated_at": now,
                "updated_str": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "started_at": self.started_at,
                "mode": self.mode,
                "is_locked": self.is_locked,
                "display_state": self.display_state,
                "known_drives": sorted(self.known_drives),
                "alarm_active": self.alarm_active,
                "alarm_id": self.alarm_id,
                "alarm_dry_run": self.alarm_dry_run,
                "alarm_started_at": self.alarm_started_at,
                "escalation_deadline_ts": self.escalation_deadline_ts,
                "escalation_remaining_sec": rem,
                "escalation_timeout_sec": int(self.cfg.get("escalation_timeout_sec", 600)),
                "alarm_reason": self.alarm_reason,
                "alarm_detail": self.alarm_detail,
                "escalated": self.escalated,
                "last_notify_results": self.last_notify_results,
                "stats": dict(self.stats),
                "events": list(self.events[-20:]),
            }
        try:
            tmp = self.state_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_file)
        except Exception as e:
            self.log(f"write_state error: {e}")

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

    def trigger_alarm(self, reason: str, detail: str, *, dry_run: bool = False, force_lock: bool = True) -> None:
        now = time.time()
        with self.lock:
            if self.mode == "OFF" and not dry_run:
                return
            if not dry_run and now < self.grace_until and not self.alarm_active:
                self.log(f"Ignored trigger during grace period: {reason}")
                return

            if force_lock and not dry_run:
                threading.Thread(target=lock_and_blank_screen, daemon=True).start()
                self.last_screen_off_at = now

            if self.alarm_active:
                self._append_event("INTRUSION_CONT", reason, detail)
                self._write_state()
                return

            timeout_sec = max(30, int(self.cfg.get("escalation_timeout_sec", 600)))
            self.alarm_active = True
            self.alarm_id = uuid.uuid4().hex[:10]
            self.alarm_dry_run = dry_run
            self.alarm_started_at = now
            self.escalation_deadline_ts = now + timeout_sec
            self.alarm_reason = reason
            self.alarm_detail = detail
            self.reminded_5m = False
            self.reminded_1m = False
            self.escalated = False
            self.stats["alarms_triggered"] += 1
            self._append_event("ALARM" if not dry_run else "TEST_ALARM", reason, detail)

        self._write_state()
        title = "[DRY-RUN TEST] Win Physical Sentry Alert" if dry_run else "🚨 Win Physical Sentry Intrusion Alert"
        mins = max(1, round(int(self.cfg.get("escalation_timeout_sec", 600)) / 60))
        body = (
            f"Time: {datetime.datetime.now().strftime('%H:%M:%S')}\n"
            f"Event: {reason}\n"
            f"Detail: {detail}\n"
            f"Action: Workstation locked & screen blanked.\n"
            f"Countdown: {mins} min until BitLocker-enforced hibernation (requires pre-boot PIN). Reply 'safe' or ACK via remote console to cancel."
        )
        self._notify_async(title, body)

    def acknowledge_alarm(self, source: str = "remote") -> None:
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
            self.reminded_5m = False
            self.reminded_1m = False
            self.grace_until = time.time() + float(self.cfg.get("alarm_cooldown_sec", 15.0))
            if was_active:
                self.stats["alarms_acked"] += 1
                self._append_event("ACK", f"Owner confirmed safe (source={source})", "BitLocker escalation countdown cancelled.")
        self._write_state()
        if was_active and not was_dry:
            self._notify_async("✅ Win Physical Sentry ACK", f"Confirmed safe via {source}. Escalation countdown cancelled; mode={self.mode} remains active.")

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
            self._append_event("MODE", f"Mode changed: {old_mode} -> {new_mode}", f"source={source}")
        if new_mode == "B":
            lock_and_blank_screen()
            with self.lock:
                self.last_screen_off_at = time.time()
                self.is_locked = bool(query_session_locked())
        self._write_state()

    def process_command_file(self) -> tuple[bool, str]:
        """Validate and execute command.json with anti-tamper & HMAC token guard."""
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
            self.acknowledge_alarm(source=source)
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
                "Dry-run alarm test (will NOT hibernate)",
                f"Initiated by {source}. ACK to clear.",
                dry_run=True,
                force_lock=False,
            )
        elif action == "stop":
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

    def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        try:
            if msg == WM_INPUT:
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
                        self.trigger_alarm(
                            "CRITICAL: Workstation unlocked while armed in Mode B!",
                            "Continuous re-lock engaged & BitLocker escalation countdown started.",
                            force_lock=True,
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
                    with self.lock:
                        old_state = self.display_state
                        self.display_state = new_state
                        if new_state == 0:
                            self.last_screen_off_at = now
                            self.display_wake_pending_ts = None
                        elif new_state == 1 and old_state == 0 and self.mode == "B" and self.is_locked:
                            if now >= self.grace_until and (now - self.last_screen_off_at) >= float(self.cfg.get("display_cooldown_sec", 15.0)):
                                self.display_wake_pending_ts = now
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

        rids = (RAWINPUTDEVICE * 2)(
            RAWINPUTDEVICE(0x01, 0x02, RIDEV_INPUTSINK, hwnd),
            RAWINPUTDEVICE(0x01, 0x06, RIDEV_INPUTSINK, hwnd),
        )
        ok_rid = user32.RegisterRawInputDevices(rids, 2, ctypes.sizeof(RAWINPUTDEVICE))
        ok_wts = wtsapi32.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
        h_pwr = user32.RegisterPowerSettingNotification(hwnd, ctypes.byref(GUID_CONSOLE_DISPLAY_STATE), 0)
        self.log(f"Win32 hooks registered: hwnd={hwnd}, raw_input={ok_rid}, wts={ok_wts}, power={bool(h_pwr)}")

        msg = wt.MSG()
        while not self.stop_event.is_set():
            ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if ret <= 0:
                break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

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
                        if prev_locked:
                            self.trigger_alarm(
                                "CRITICAL: Workstation unlocked while armed in Mode B!",
                                "Session unlocked without disarm; enforcing continuous re-lock.",
                                force_lock=True,
                            )
                        else:
                            lock_and_blank_screen()

                # Pure display state 0->1 without physical HID: re-blank silently & log observation only
                wake_obs = False
                with self.lock:
                    if (
                        self.display_wake_pending_ts is not None
                        and self.mode == "B"
                        and self.is_locked
                        and self.display_state == 1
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
                            self.acknowledge_alarm(source="telegram_reply")
                            continue

                    if remaining <= 300 and not rem5:
                        with self.lock:
                            self.reminded_5m = True
                        if not dry_run:
                            self._notify_async("⚠️ Win Physical Sentry (5 min left)", "5 minutes until BitLocker hibernation! Reply 'safe' or ACK now if false alarm.")
                    if remaining <= 60 and not rem1:
                        with self.lock:
                            self.reminded_1m = True
                        if not dry_run:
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
                            time.sleep(3.0)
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

            time.sleep(0.5)

    def run(self) -> None:
        self.pid_file.write_text(str(os.getpid()), encoding="utf-8")
        self.log(f"WinPhysicalSentry starting pid={os.getpid()} mode={self.mode} is_locked={self.is_locked}")
        sup = threading.Thread(target=self._supervisor_loop, daemon=True)
        sup.start()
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
            self.log("WinPhysicalSentry stopped.")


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
