# -*- coding: utf-8 -*-
"""Zero-dependency, hardened multi-channel alert notifiers for Win Physical Sentry.

Supported channels (configured via config.json, never hardcoded):
  - Telegram Bot (outbound alerts + optional getUpdates reply-to-ACK polling)
  - Bark (iOS critical/time-sensitive push)
  - Generic / WeCom / DingTalk / Feishu / Discord / Slack Webhook
  - ntfy.sh (or self-hosted ntfy)

Security guardrails:
  - Enforces https:// scheme (only allows http:// for explicit loopback 127.0.0.1 / localhost).
  - Blocks link-local / cloud metadata targets (169.254.0.0/16, fe80::/10, 0.0.0.0).
  - Redacts tokens, device keys, and query secrets from all error messages & logs.
"""
from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterable, Optional

_SECRET_PATTERNS = (
    re.compile(r"(bot\d+:[A-Za-z0-9_-]{10,})"),
    re.compile(r"([?&](?:token|key|secret|access_token|sign|auth)=)[^&\s]+", re.IGNORECASE),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
)

_BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "0.0.0.0"}


def redact_secrets(text: str) -> str:
    """Strip potential tokens/keys from error strings before writing to logs or state."""
    out = str(text or "")
    out = _SECRET_PATTERNS[0].sub("bot<REDACTED>", out)
    out = _SECRET_PATTERNS[1].sub(r"\1<REDACTED>", out)
    out = _SECRET_PATTERNS[2].sub(r"\1<REDACTED>", out)
    return out[:240]


def validate_endpoint_url(url: str) -> tuple[bool, str]:
    """Validate notifier URL against SSRF and unsafe schemes."""
    u = str(url or "").strip()
    if not u:
        return False, "empty_url"
    try:
        parsed = urllib.parse.urlparse(u)
    except Exception:
        return False, "invalid_url"

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing_host"
    if host in _BLOCKED_HOSTS:
        return False, "blocked_metadata_host"

    # Reject link-local / unspecified IP literals
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return False, "blocked_ip_range"
    except ValueError:
        pass

    if scheme == "https":
        return True, "ok"
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return True, "ok_loopback"
    return False, f"disallowed_scheme:{scheme}"


def _http_post_json(url: str, payload: dict[str, Any], extra_headers: Optional[dict[str, str]] = None, timeout: float = 10.0) -> dict[str, Any]:
    ok, reason = validate_endpoint_url(url)
    if not ok:
        return {"ok": False, "error": reason}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "win-physical-sentry/1.0"}
    if isinstance(extra_headers, dict):
        for k, v in extra_headers.items():
            if isinstance(k, str) and isinstance(v, str) and "\r" not in k and "\n" not in k and "\r" not in v and "\n" not in v:
                headers[k] = v
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"ok": 200 <= resp.status < 300, "status": resp.status}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"http_{e.code}"}
    except Exception as e:
        return {"ok": False, "error": redact_secrets(f"{type(e).__name__}: {e}")}


def send_telegram(cfg: dict[str, Any], text: str) -> dict[str, Any]:
    token = str(cfg.get("bot_token") or "").strip()
    chat_id = str(cfg.get("chat_id") or "").strip()
    api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
    if not token or not chat_id:
        return {"ok": False, "error": "telegram_config_incomplete"}
    url = f"{api_base}/bot{token}/sendMessage"
    return _http_post_json(url, {"chat_id": chat_id, "text": text})


def poll_telegram_ack(cfg: dict[str, Any], alarm_started_at: float, ack_keywords: Iterable[str]) -> bool:
    """Check recent Telegram replies from the configured owner chat_id after alarm_started_at."""
    if not cfg.get("enabled") or not cfg.get("poll_reply_ack", True):
        return False
    token = str(cfg.get("bot_token") or "").strip()
    chat_id = str(cfg.get("chat_id") or "").strip()
    api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
    if not token or not chat_id:
        return False
    url = f"{api_base}/bot{token}/getUpdates?limit=10&timeout=0"
    ok, _ = validate_endpoint_url(url)
    if not ok:
        return False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "win-physical-sentry/1.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not isinstance(data, dict) or not data.get("ok"):
            return False
        kws = [str(k).lower() for k in ack_keywords if str(k).strip()]
        for upd in data.get("result") or []:
            msg = upd.get("message") or {}
            msg_chat = str((msg.get("chat") or {}).get("id") or "")
            msg_date = float(msg.get("date") or 0)
            msg_text = str(msg.get("text") or "").strip().lower()
            if msg_chat == chat_id and msg_date >= (alarm_started_at - 2.0) and msg_text:
                if msg_text == "1" or any(kw in msg_text for kw in kws if kw != "1"):
                    return True
    except Exception:
        return False
    return False


def send_bark(cfg: dict[str, Any], title: str, body: str) -> dict[str, Any]:
    server = str(cfg.get("server_url") or "https://api.day.app").rstrip("/")
    device_key = str(cfg.get("device_key") or "").strip()
    if not device_key:
        return {"ok": False, "error": "bark_device_key_missing"}
    url = f"{server}/push"
    payload = {
        "device_key": device_key,
        "title": title[:80],
        "body": body[:1000],
        "sound": str(cfg.get("sound") or "alarm"),
        "level": str(cfg.get("level") or "timeSensitive"),
        "group": "win-physical-sentry",
    }
    return _http_post_json(url, payload)


def send_webhook(cfg: dict[str, Any], title: str, body: str) -> dict[str, Any]:
    url = str(cfg.get("url") or "").strip()
    style = str(cfg.get("payload_style") or "generic").lower()
    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
    full_text = f"{title}\n{body}"
    if style == "feishu":
        payload: dict[str, Any] = {"msg_type": "text", "content": {"text": full_text}}
    elif style in ("wecom", "dingtalk"):
        payload = {"msgtype": "text", "text": {"content": full_text}}
    elif style == "discord":
        payload = {"content": full_text[:1900]}
    elif style == "slack":
        payload = {"text": full_text}
    else:
        payload = {"title": title, "text": full_text, "body": body}
    return _http_post_json(url, payload, extra_headers=headers)


def send_ntfy(cfg: dict[str, Any], title: str, body: str) -> dict[str, Any]:
    topic_url = str(cfg.get("topic_url") or "").strip()
    ok, reason = validate_endpoint_url(topic_url)
    if not ok:
        return {"ok": False, "error": reason}
    req = urllib.request.Request(
        topic_url,
        data=body.encode("utf-8"),
        headers={
            "Title": title.encode("ascii", errors="ignore").decode("ascii") or "Physical Sentry Alert",
            "Priority": "urgent",
            "Tags": "rotating_light,lock",
            "User-Agent": "win-physical-sentry/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return {"ok": 200 <= resp.status < 300, "status": resp.status}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"http_{e.code}"}
    except Exception as e:
        return {"ok": False, "error": redact_secrets(f"{type(e).__name__}: {e}")}


def dispatch_alerts(notifiers_cfg: dict[str, Any], title: str, body: str) -> dict[str, dict[str, Any]]:
    """Send alert across all enabled channels; returns sanitized per-channel status."""
    results: dict[str, dict[str, Any]] = {}
    if not isinstance(notifiers_cfg, dict):
        return results

    tg = notifiers_cfg.get("telegram") or {}
    if isinstance(tg, dict) and tg.get("enabled"):
        results["telegram"] = send_telegram(tg, f"{title}\n{body}")

    bark = notifiers_cfg.get("bark") or {}
    if isinstance(bark, dict) and bark.get("enabled"):
        results["bark"] = send_bark(bark, title, body)

    wh = notifiers_cfg.get("webhook") or {}
    if isinstance(wh, dict) and wh.get("enabled"):
        results["webhook"] = send_webhook(wh, title, body)

    ntfy = notifiers_cfg.get("ntfy") or {}
    if isinstance(ntfy, dict) and ntfy.get("enabled"):
        results["ntfy"] = send_ntfy(ntfy, title, body)

    return results
