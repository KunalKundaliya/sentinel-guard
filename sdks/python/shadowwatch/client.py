"""Zero-dependency SHADOWWATCH Python client with HMAC signing, timeouts, and exponential backoff."""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .exceptions import ShadowWatchError


class ShadowWatchClient:
    """Client for sending application security telemetry to SHADOWWATCH."""

    def __init__(
        self,
        base_url: str,
        app_id: str,
        api_key: str,
        hmac_secret: str = "",
        timeout: float = 3.0,
        max_retries: int = 3,
        base_backoff: float = 0.15,
        fail_silent: bool = False,
        default_ip: str = "127.0.0.1",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.app_id = app_id
        self.api_key = api_key
        self.hmac_secret = hmac_secret
        self.timeout = timeout
        self.max_retries = max_retries
        self.base_backoff = base_backoff
        self.fail_silent = fail_silent
        self.default_ip = default_ip

    def track(
        self,
        event_type: str,
        user_id: str,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        ip_address: Optional[str] = None,
        session_id: Optional[str] = None,
        user_agent: Optional[str] = None,
        device_info: Optional[Dict[str, Any]] = None,
        risk_context: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Track a single user security event.

        Example:
            shadowwatch.track('user.login', user_id, {'method': 'password'})
        """
        payload = self._normalize_event({
            "event_id": event_id,
            "event_type": event_type,
            "user_id": user_id,
            "ip_address": ip_address,
            "session_id": session_id,
            "user_agent": user_agent,
            "device_info": device_info,
            "risk_context": risk_context,
            "timestamp": timestamp,
            "metadata": metadata or {},
        })
        return self._send_with_retry("/api/v1/events", payload)

    def track_batch(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Submit up to 200 security events in a single batch request."""
        normalized = [self._normalize_event(dict(ev)) for ev in events]
        return self._send_with_retry("/api/v1/events/batch", {"events": normalized})

    def _normalize_event(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        cleaned: Dict[str, Any] = {
            "event_id": ev.get("event_id") or f"evt_{uuid.uuid4().hex[:16]}",
            "app_id": self.app_id,
            "user_id": ev.get("user_id", ""),
            "event_type": ev.get("event_type", ""),
            "ip_address": ev.get("ip_address") or self.default_ip,
            "timestamp": ev.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "metadata": ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {},
        }
        for opt in ("session_id", "user_agent", "device_info", "risk_context", "geo_country", "geo_city"):
            if ev.get(opt) is not None:
                cleaned[opt] = ev[opt]
        return cleaned

    def _send_with_retry(self, endpoint: str, body: Dict[str, Any]) -> Dict[str, Any]:
        raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        url = f"{self.base_url}{endpoint}"
        attempt = 0

        while True:
            attempt += 1
            try:
                status, resp_body, retry_after = self._execute_http(url, raw_body)
                decoded = self._safe_json(resp_body)

                if 200 <= status < 300:
                    return decoded

                if (status == 429 or status >= 500) and attempt <= self.max_retries:
                    self._sleep_backoff(attempt, retry_after)
                    continue

                err = decoded.get("error", {}) if isinstance(decoded, dict) else {}
                raise ShadowWatchError(
                    message=str(err.get("message") or f"SHADOWWATCH API returned HTTP {status}"),
                    status_code=status,
                    error_code=str(err.get("code") or "API_ERROR"),
                    details=err.get("details") if isinstance(err.get("details"), dict) else {},
                )
            except ShadowWatchError as exc:
                if exc.error_code == "TRANSPORT_ERROR" and attempt <= self.max_retries:
                    self._sleep_backoff(attempt, None)
                    continue
                if self.fail_silent:
                    return {
                        "success": False,
                        "error": {
                            "code": exc.error_code,
                            "message": str(exc),
                            "status": exc.status_code,
                        },
                    }
                raise

    def _execute_http(self, url: str, raw_body: bytes) -> tuple[int, str, Optional[int]]:
        ts = str(int(time.time()))
        nonce = uuid.uuid4().hex
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-ShadowWatch-Key": self.api_key,
            "X-ShadowWatch-Timestamp": ts,
            "X-ShadowWatch-Nonce": nonce,
        }

        if self.hmac_secret:
            msg = f"{ts}.".encode("utf-8") + raw_body
            sig = hmac.new(self.hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            headers["X-ShadowWatch-Signature"] = sig

        req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.getcode(), resp.read().decode("utf-8"), None
        except urllib.error.HTTPError as http_err:
            retry_after_hdr = http_err.headers.get("Retry-After") if http_err.headers else None
            retry_after = int(retry_after_hdr) if retry_after_hdr and retry_after_hdr.isdigit() else None
            body = http_err.read().decode("utf-8", errors="replace")
            return http_err.code, body, retry_after
        except (urllib.error.URLError, TimeoutError, OSError) as net_err:
            raise ShadowWatchError(
                f"Transport/timeout error: {net_err}",
                status_code=0,
                error_code="TRANSPORT_ERROR",
            ) from net_err

    def _sleep_backoff(self, attempt: int, retry_after: Optional[int]) -> None:
        if retry_after and retry_after > 0:
            time.sleep(min(10, retry_after))
            return
        delay = self.base_backoff * (2 ** (attempt - 1))
        jitter = random.uniform(0, max(0.01, delay * 0.25))
        time.sleep(delay + jitter)

    @staticmethod
    def _safe_json(text: str) -> Dict[str, Any]:
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else {"success": False, "raw": text}
        except json.JSONDecodeError:
            return {"success": False, "raw": text}
