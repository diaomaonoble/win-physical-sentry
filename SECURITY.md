# Security Policy & Defensive Red-Team Audit

## 1. Threat Model

**Win Physical Sentry** is designed to mitigate **opportunistic & physical-access threats** against an unattended Windows 10/11 workstation running background AI agents or remote services:

| Threat Scenario | Defense Layer | Expected Outcome |
| :--- | :--- | :--- |
| Unauthorized person moves physical mouse / presses keyboard | Raw Input (`WM_INPUT`, `hDevice != 0`) + sliding window (`>= 40px / 2s`) | Immediate `LockWorkStation()` + screen blank + mobile alert + 10-min BitLocker countdown |
| Unauthorized person inserts USB drive to exfiltrate files | `WM_DEVICECHANGE (DBT_DEVTYP_VOLUME)` + `GetLogicalDrives()` polling | Immediate lock + alert + 10-min countdown (works even while locked) |
| Attacker unlocks screen (e.g. shoulder-surfed Windows login PIN) | `WM_WTSSESSION_CHANGE` + accurate 64-bit `WTSSessionInfoEx` polling | Immediate continuous 1s re-locking + highest-priority alert |
| Owner unable to respond within 10 minutes of intrusion | `execute_bitlocker_hibernate()` (`shutdown /h`) | Full system hibernation → enforces **BitLocker pre-boot multi-digit PIN** on next power-on |
| Background AI / automation uses `SendInput` / virtual HID | `hDevice == 0` filter + virtual HID allow-ignore list | 0 false alarms; background AI tasks continue uninterrupted |
| Local low-privilege process attempts to spoof `command.json` (`disarm`) | `.control_token` constant-time HMAC check + symlink/size guard | Spoofed command rejected and logged as `SECURITY_TAMPER` |
| Malicious webhook URL attempts SSRF / credential exfiltration | Strict `https://` allowlist (plus explicit loopback), metadata IP block, secret redaction | Unsafe endpoints blocked; tokens stripped from all logs/state |

---

## 2. Defensive Red-Team Simulation Report

All 10 defensive red-team scenarios are codified and continuously verified in [`tests/test_redteam_security.py`](tests/test_redteam_security.py):

1. **RT-01 Command Tampering & DoS**: Verified rejection of 64 KB oversized payloads, invalid UTF-8/JSON, non-object JSON arrays, and command-injection strings (`"disarm && calc.exe"`).
2. **RT-02 Local Disarm Spoofing**: Verified that writing `{"action": "disarm"}` without or with an invalid `.control_token` is blocked via `hmac.compare_digest` and increments `tamper_rejected`.
3. **RT-03 AI Injection & Virtual HID Flood**: Verified 1,000 consecutive `hDevice == 0` + virtual HID (`HID#HIDCLASS`) events produce **0 false alarms**.
4. **RT-04 Slow-Creep Physical Evasion**: Verified micro-jitter spread over >2s is ignored while deliberate slow-creep movement (`20 x 2px` within 1.5s) reliably triggers alarm.
5. **RT-05 Hibernate Resume Wall-Clock Jump Regression**: Verified that when hibernation freezes the process for >1 hour (`4081s`), waking up does **NOT** trigger a false `TimeoutExpired` fallback `shutdown /s`.
6. **RT-06 Immediate Hibernate Failure Fallback**: Verified that if `shutdown /h` fails immediately (`rc=1` in `0.2s`), fallback `shutdown /s /f /t 0` executes as designed.
7. **RT-07 64-bit `WTSINFOEXW` Struct Alignment Regression**: Verified exact offset-16 `SessionFlags` decoding (`Level@0`, `pad@4`, `SessionId@8`, `SessionState@12`, `SessionFlags@16`) so unlocked sessions are never misreported as locked.
8. **RT-08 Notifier SSRF & Secret Redaction**: Verified rejection of `file://`, `gopher://`, plain `http://` external URLs, and cloud metadata IP `169.254.169.254`; verified bot tokens, Bearer tokens, and query secrets are stripped before logging.
9. **RT-09 Symlink / Reparse Point Swap Defense**: Verified `is_safe_ordinary_file()` rejects symlinked `command.json` / `state.json`.
10. **RT-10 Mode-B PIN Breach (60s Rapid Escalation + Blackout Curtain)**: Verified unauthorized unlock during grace period is never ignored (`ignore_grace=True`), immediately activates full-screen blackout curtain, compresses BitLocker countdown to 60s, and cleanly lifts curtain + disarms upon authenticated `ack_disarm`.

---

## 3. Honest Security Boundaries (What This Tool Does NOT Solve Alone)

1. **BitLocker Pre-Boot Multi-Digit PIN Is Mandatory for Offline Security**: Without BitLocker TPM + multi-digit PIN (and disabled S3 sleep + disabled Fast Startup + BIOS/UEFI password + Kernel DMA Protection), physical hibernation alone cannot protect against offline disk removal or firmware tampering. **Always back up your 48-digit BitLocker recovery key offline before enabling pre-boot PIN!**
2. **Same-User / Administrator Compromise**: Because the sentry daemon runs in the user's interactive Windows session to access Raw Input and `LockWorkStation()`, an attacker who already holds Administrator/SYSTEM code execution on the host can terminate the daemon. Restrict NTFS ACLs on the sentry directory (`icacls` to current user + SYSTEM only) so sandboxed or secondary local accounts cannot read `.control_token` or modify scripts.
3. **Hard Power-Off / Battery Pull**: If an intruder immediately holds the physical power button for 5 seconds, the OS cannot send a final network alert — which is precisely why **BitLocker pre-boot multi-digit PIN** is essential so a hard power-off still leaves the disk cryptographically sealed.
