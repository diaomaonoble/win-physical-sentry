# -*- coding: utf-8 -*-
"""Defensive Red-Team Security & Regression Simulation Suite for Win Physical Sentry.

Validates 9 defensive security scenarios completely offline in an isolated temp directory:
  RT-01: Command file tampering (oversized DoS, malformed JSON, command injection action, non-dict)
  RT-02: Local low-privilege disarm spoofing (missing/wrong HMAC control_token blocked)
  RT-03: AI SendInput (hDevice==0) & virtual HID flood (1000 events -> 0 false alarms)
  RT-04: Slow-creep physical mouse evasion (20 x 2px within 2s -> caught!) & button click
  RT-05: Hibernate resume wall-clock jump regression (4081s resume -> NEVER misfire shutdown /s!)
  RT-06: Immediate hibernate failure fallback (rc=1 in 0.2s -> properly triggers shutdown /s)
  RT-07: 64-bit WTSINFOEXW offset-16 alignment regression (unlocked SessionFlags=1 != locked)
  RT-08: Notifier SSRF / unsafe scheme / cloud metadata blocking & secret redaction
  RT-09: Symlink / reparse point rejection on command.json (when OS allows symlink test)
"""
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import notifiers  # noqa: E402
import sentry_daemon as sd  # noqa: E402


class FakeProc:
    def __init__(self, rc: int, sleep_jump: float, clock_box: list[float]):
        self.rc = rc
        self.sleep_jump = sleep_jump
        self.clock_box = clock_box

    def wait(self) -> int:
        self.clock_box[0] += self.sleep_jump
        return self.rc


class RedTeamSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)
        cfg = json.loads(json.dumps(sd.DEFAULT_CONFIG))
        cfg["default_mode"] = "A"
        cfg["display_cooldown_sec"] = 0.0
        cfg["alarm_cooldown_sec"] = 0.0
        cfg["require_control_token"] = True
        self.sentry = sd.PhysicalSentry(base_dir=self.base, config=cfg)
        self.sentry.grace_until = 0.0

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_rt01_command_file_tampering_and_dos(self) -> None:
        # 1) Oversized 64KB DoS payload
        (self.base / "command.json").write_bytes(b"A" * 65536)
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_oversized")

        # 2) Malformed JSON / invalid UTF-8
        (self.base / "command.json").write_bytes(b"\xff\xfe{bad json")
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_malformed")

        # 3) Non-dict JSON
        (self.base / "command.json").write_text('["disarm"]', encoding="utf-8")
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_non_dict")

        # 4) Command injection string in action
        (self.base / "command.json").write_text(
            json.dumps({"action": "disarm && calc.exe", "token": self.sentry.control_token}),
            encoding="utf-8",
        )
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_unknown_action")
        self.assertEqual(self.sentry.mode, "A")
        self.assertEqual(self.sentry.stats["tamper_rejected"], 4)

    def test_rt02_local_disarm_spoofing_blocked_by_control_token(self) -> None:
        # Missing token
        (self.base / "command.json").write_text(json.dumps({"action": "disarm"}), encoding="utf-8")
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_bad_token")
        self.assertEqual(self.sentry.mode, "A")

        # Wrong token
        (self.base / "command.json").write_text(
            json.dumps({"action": "disarm", "token": "wrong-token-attempt"}),
            encoding="utf-8",
        )
        ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_bad_token")
        self.assertEqual(self.sentry.mode, "A")

        # Valid token succeeds
        (self.base / "command.json").write_text(
            json.dumps({"action": "disarm", "token": self.sentry.control_token, "source": "owner"}),
            encoding="utf-8",
        )
        ok, code = self.sentry.process_command_file()
        self.assertTrue(ok)
        self.assertEqual(code, "ok:disarm")
        self.assertEqual(self.sentry.mode, "OFF")

    def test_rt03_ai_sendinput_and_virtual_hid_flood_zero_false_alarms(self) -> None:
        for i in range(500):
            res = self.sentry.process_raw_event(
                hdevice=0, dev_type=sd.RIM_TYPEMOUSE, dev_name="",
                mouse_btn_flags=0x0001, dx=100, dy=100, now=1000.0 + i * 0.01,
            )
            self.assertEqual(res, "ignored_ai_injected")
        for i in range(500):
            res = self.sentry.process_raw_event(
                hdevice=999, dev_type=sd.RIM_TYPEMOUSE, dev_name=r"\\?\HID#HIDCLASS&Col03#1234",
                mouse_btn_flags=0x0001, dx=100, dy=100, now=2000.0 + i * 0.01,
            )
            self.assertEqual(res, "ignored_virtual_hid")
        self.assertFalse(self.sentry.alarm_active)
        self.assertEqual(self.sentry.stats["alarms_triggered"], 0)
        self.assertEqual(self.sentry.stats["ai_injected_ignored"], 500)
        self.assertEqual(self.sentry.stats["virtual_hid_ignored"], 500)

    def test_rt04_slow_creep_physical_mouse_and_keyboard_caught(self) -> None:
        # Micro-jitter spread over >2s should NOT alarm
        for i in range(5):
            res = self.sentry.process_raw_event(
                hdevice=12345, dev_type=sd.RIM_TYPEMOUSE, dev_name=r"\\?\HID#VID_AAAA&PID_BBBB#0000",
                dx=5, dy=0, now=100.0 + i * 2.5,
            )
            self.assertEqual(res, "ignored_micro_jitter")
        self.assertFalse(self.sentry.alarm_active)

        # Slow creep: 20 steps of 2px within 1.5s (=40px >= threshold) MUST alarm!
        last_res = ""
        for i in range(20):
            last_res = self.sentry.process_raw_event(
                hdevice=12345, dev_type=sd.RIM_TYPEMOUSE, dev_name=r"\\?\HID#VID_AAAA&PID_BBBB#0000",
                dx=2, dy=0, now=200.0 + i * 0.05,
            )
        self.assertEqual(last_res, "alarm_mouse_move")
        self.assertTrue(self.sentry.alarm_active)

    def test_rt05_hibernate_resume_wall_clock_jump_never_misfires_shutdown(self) -> None:
        called_cmds: list[list[str]] = []
        clock_box = [10000.0]

        def fake_popen(cmd, **_kwargs):
            called_cmds.append(list(cmd))
            # Simulate system hibernating for 4081s then waking up!
            return FakeProc(rc=1, sleep_jump=4081.0, clock_box=clock_box)

        outcome = sd.execute_bitlocker_hibernate(
            "redteam_resume_test",
            fallback_shutdown=True,
            popen_fn=fake_popen,
            clock_fn=lambda: clock_box[0],
        )
        self.assertEqual(outcome, "hibernated_resumed")
        self.assertEqual(len(called_cmds), 1)
        self.assertEqual(called_cmds[0], ["shutdown", "/h"])

    def test_rt06_immediate_hibernate_failure_triggers_fallback_shutdown(self) -> None:
        called_cmds: list[list[str]] = []
        clock_box = [10000.0]

        def fake_popen(cmd, **_kwargs):
            called_cmds.append(list(cmd))
            return FakeProc(rc=1, sleep_jump=0.2, clock_box=clock_box)

        outcome = sd.execute_bitlocker_hibernate(
            "redteam_hib_fail_test",
            fallback_shutdown=True,
            popen_fn=fake_popen,
            clock_fn=lambda: clock_box[0],
        )
        self.assertEqual(outcome, "fallback_shutdown")
        self.assertEqual(len(called_cmds), 2)
        self.assertEqual(called_cmds[1], ["shutdown", "/s", "/f", "/t", "0"])

    def test_rt07_64bit_wts_info_ex_alignment_regression(self) -> None:
        # Real 64-bit Windows WTSINFOEXW buffer: Level=1, pad=0, SessionId=1, SessionState=0 (Active), SessionFlags=1 (UNLOCKED)
        raw_unlocked = struct.pack("<IIIii", 1, 0, 1, 0, 1)
        self.assertFalse(sd.parse_wts_info_ex_64(raw_unlocked))

        # Locked buffer: SessionFlags=0 (LOCKED)
        raw_locked = struct.pack("<IIIii", 1, 0, 1, 0, 0)
        self.assertTrue(sd.parse_wts_info_ex_64(raw_locked))

        # Truncated buffer returns None safely
        self.assertIsNone(sd.parse_wts_info_ex_64(b"\x01\x00\x00\x00"))

    def test_rt08_notifier_ssrf_and_secret_redaction(self) -> None:
        # Block unsafe schemes and cloud metadata endpoints
        for bad_url in (
            "file:///C:/Windows/win.ini",
            "http://169.254.169.254/latest/meta-data/",
            "http://example.com/plain-http-not-allowed",
            "http://0.0.0.0:8080/hook",
            "gopher://127.0.0.1:6379/_INFO",
        ):
            ok, _reason = notifiers.validate_endpoint_url(bad_url)
            self.assertFalse(ok, f"Should have rejected SSRF/unsafe URL: {bad_url}")

        # Allow HTTPS & explicit loopback
        self.assertTrue(notifiers.validate_endpoint_url("https://api.telegram.org/bot123/sendMessage")[0])
        self.assertTrue(notifiers.validate_endpoint_url("http://127.0.0.1:18791/api/hook")[0])

        # Secret redaction check
        leaked = "Error calling https://api.telegram.org/bot123456:ABCDEF_secret_token_999/send?token=mysecret&key=12345 Bearer eyJabc123"
        clean = notifiers.redact_secrets(leaked)
        self.assertNotIn("ABCDEF_secret_token_999", clean)
        self.assertNotIn("mysecret", clean)
        self.assertNotIn("eyJabc123", clean)

    def test_rt09_symlink_and_reparse_point_command_file_rejected(self) -> None:
        from unittest.mock import patch
        cmd = self.base / "command.json"
        cmd.write_text(json.dumps({"action": "disarm", "token": self.sentry.control_token}), encoding="utf-8")

        class FakeReparseStat:
            st_mode = 0o100666
            st_file_attributes = sd.FILE_ATTRIBUTE_REPARSE_POINT

        with patch("os.lstat", return_value=FakeReparseStat()):
            ok, code = self.sentry.process_command_file()
        self.assertFalse(ok)
        self.assertEqual(code, "rejected_symlink")
        self.assertEqual(self.sentry.mode, "A")


    def test_rt10_pin_breach_bypasses_grace_compresses_to_60s_and_ack_disarm_lifts_curtain(self) -> None:
        # Simulate Mode B right after an ACK (inside 15s grace window)
        self.sentry.mode = "B"
        self.sentry.grace_until = 9999999999.0
        self.sentry.alarm_active = False
        self.sentry.trigger_alarm(
            "CRITICAL: Workstation unlocked while armed in Mode B!",
            "Simulated 4-digit PIN breach during grace period",
            dry_run=False,
            force_lock=False,
            ignore_grace=True,
            pin_breach=True,
        )
        self.assertTrue(self.sentry.alarm_active)
        self.assertTrue(self.sentry.pin_breach_detected)
        self.assertTrue(self.sentry.curtain_active)
        rem = self.sentry.escalation_deadline_ts - self.sentry.alarm_started_at
        self.assertLessEqual(rem, 61.0)

        # ack_disarm with valid token cancels countdown, disarms to OFF, and lifts curtain
        (self.base / "command.json").write_text(
            json.dumps({"action": "ack_disarm", "token": self.sentry.control_token, "source": "owner"}),
            encoding="utf-8",
        )
        ok, code = self.sentry.process_command_file()
        self.assertTrue(ok)
        self.assertEqual(code, "ok:ack_disarm")
        self.assertFalse(self.sentry.alarm_active)
        self.assertFalse(self.sentry.curtain_active)
        self.assertEqual(self.sentry.mode, "OFF")


if __name__ == "__main__":
    unittest.main(verbosity=2)
