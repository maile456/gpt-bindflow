"""Fresh-code URL mailbox adapter for the standalone email-change flow.

Only mailbox records, OTP parsing/freshness helpers, and the callable polling
provider live here. Existing-account login is owned by ``backend_runtime``.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover - reported when polling is attempted
    requests = None


_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_CODE_CONTEXT_RE = re.compile(
    r"(?:code|otp|passcode|verification|verify|security|openai|chatgpt|验证码|確認|認証).{0,80}?(\d{6})",
    re.IGNORECASE | re.DOTALL,
)
_TIMESTAMP_KEYS = (
    "receivedAt", "received_at", "receivedDateTime", "createdAt",
    "created_at", "timestamp", "date",
)
_CODE_KEYS = {
    "code", "otp", "otp_code", "verification_code", "verificationCode",
    "passcode", "security_code",
}
_OTP_TIMESTAMP_SKEW_SECONDS = 3.0


class OtpTimeout(RuntimeError):
    """No fresh OTP was observed before the configured deadline."""


@dataclass(frozen=True)
class MailboxRecord:
    email: str
    code_url: str


def _redact_email(value: str) -> str:
    text = str(value or "").strip()
    if "@" not in text:
        return "<EMAIL>"
    local, domain = text.split("@", 1)
    return f"{(local[:1] or '*')}***@{domain}"


def _redact_url(value: str) -> str:
    try:
        parsed = urlparse(str(value or ""))
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return "<URL>"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or "/"
        return f"{parsed.scheme.lower()}://{parsed.hostname}{port}{path}"
    except (TypeError, ValueError):
        return "<URL>"


def _redact_text(value: Any, limit: int = 240) -> str:
    """Remove URLs, OTPs, and token-shaped fragments from upstream errors."""
    text = str(value or "")
    text = re.sub(r"\b[^\s@<>/\\:]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "<EMAIL>", text)
    text = re.sub(r"https?://[^\s\"'<>]+", "<URL>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d{6}\b", "<OTP>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <TOKEN>", text)
    text = re.sub(r"(?i)\b(?:cookie|authorization|token|secret|password)\s*[:=]\s*[^\s,;]+", "<REDACTED>", text)
    text = re.sub(r"\b[A-Za-z0-9_-]{40,}\b", "<DYNAMIC>", text)
    return text[:limit]


def _origin(value: str) -> tuple[str, str, int | None] | None:
    try:
        parsed = urlparse(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        return parsed.scheme.lower(), parsed.hostname.lower(), parsed.port
    except ValueError:
        return None


def _coerce_timestamp(value: Any) -> float | None:
    if value in (None, "") or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 100_000_000_000:
            number /= 1000.0
        return number if number > 0 else None
    text = str(value).strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return _coerce_timestamp(float(text))
    try:
        from datetime import datetime

        # ``fromisoformat`` covers the normal JSON/RFC-3339 forms.  The local
        # mailbox service also emits timestamps such as
        # ``2026/8/25 0:31:17`` (slashes and non-padded fields), which are
        # valid observations but are not accepted by ``fromisoformat``.  Try
        # a bounded set of common mailbox representations before treating the
        # value as untimestamped; freshness checks depend on this distinction.
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
        for pattern in (
            "%Y/%m/%d %H:%M:%S%z",
            "%Y/%m/%d %H:%M:%S",
            "%Y/%m/%d %H:%M%z",
            "%Y/%m/%d %H:%M",
            "%Y-%m-%d %H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M%z",
            "%Y-%m-%d %H:%M",
        ):
            try:
                return datetime.strptime(text, pattern).timestamp()
            except ValueError:
                continue
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def _mapping_timestamp(value: dict[str, Any]) -> float | None:
    """Return the first valid message timestamp in a JSON object.

    Some mailbox APIs include more than one timestamp field and occasionally
    return an empty or malformed value in the first field.  Do not stop at
    that invalid field and accidentally treat the object as untimestamped.
    """
    for key in _TIMESTAMP_KEYS:
        if key not in value:
            continue
        timestamp = _coerce_timestamp(value.get(key))
        if timestamp is not None:
            return timestamp
    return None


def _normalize_after_ts(value: Any) -> float | None:
    """Normalize the optional lower bound; non-positive values mean unset."""
    if value is None:
        return None
    try:
        normalized = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return normalized if normalized > 0 else None


def _is_fresh_observation(observed_ts: float | None, after_ts: Any) -> bool:
    """Whether an OTP observation can be tied to the current send attempt."""
    cutoff = _normalize_after_ts(after_ts)
    if cutoff is None:
        return True
    return observed_ts is not None and observed_ts >= cutoff - _OTP_TIMESTAMP_SKEW_SECONDS


def _walk_json_for_code(
    value: Any,
    after_ts: float | None,
    inherited_ts: float | None = None,
) -> tuple[str | None, float | None]:
    after_ts = _normalize_after_ts(after_ts)
    if isinstance(value, dict):
        timestamp = _mapping_timestamp(value)
        effective_ts = timestamp if timestamp is not None else inherited_ts
        for key, item in value.items():
            if str(key) in _CODE_KEYS:
                match = _CODE_RE.fullmatch(str(item or "").strip())
                if match and (
                    after_ts is None
                    or _is_fresh_observation(effective_ts, after_ts)
                ):
                    return match.group(1), effective_ts
            code, item_ts = _walk_json_for_code(item, after_ts, effective_ts)
            if code:
                return code, item_ts if item_ts is not None else effective_ts
    elif isinstance(value, list):
        for item in value:
            code, timestamp = _walk_json_for_code(item, after_ts, inherited_ts)
            if code:
                return code, timestamp if timestamp is not None else inherited_ts
    return None, None


def _extract_text_code(text: str) -> str | None:
    text = str(text or "")
    contextual = _CODE_CONTEXT_RE.search(text)
    if contextual:
        return contextual.group(1)
    candidates = _CODE_RE.findall(text)
    # A lone six-digit value is common in simple code endpoints.  Avoid broad
    # extraction when a page contains several unrelated numeric identifiers.
    return candidates[0] if len(candidates) == 1 else None


class CodeUrlOtpProvider:
    """Poll a configured mailbox URL until a fresh six-digit OTP appears."""

    codex_max_email_otp_attempts = 3

    def __init__(self, records: list[MailboxRecord], timeout: int = 180, interval: float = 3.0):
        self._records = {record.email.casefold(): record for record in records}
        self.timeout = max(10, int(timeout))
        self.interval = max(0.5, float(interval))
        self._last_code: dict[str, str] = {}
        self._last_observed_ts: dict[str, float | None] = {}
        self._session = requests.Session() if requests is not None else None

    def __call__(self, email: str, after_ts: float | None = None, **_: Any) -> str:
        if self._session is None:
            raise RuntimeError("auto OTP requires the Python requests package")
        record = self._records.get(str(email or "").casefold())
        if record is None:
            raise KeyError(f"no code_url configured for {_redact_email(email)}")
        deadline = time.time() + self.timeout
        record_key = record.email.casefold()
        last_error = ""
        while time.time() < deadline:
            try:
                code, observed_ts = self._fetch(record, after_ts=after_ts)
                if code and _is_fresh_observation(observed_ts, after_ts):
                    previous = self._last_code.get(record_key)
                    previous_ts = self._last_observed_ts.get(record_key)
                    # Avoid returning the same un-timestamped snapshot forever,
                    # while allowing a repeated six-digit code when the mailbox
                    # reports a newer message timestamp.
                    if not (
                        previous == code
                        and (
                            observed_ts is None
                            or (previous_ts is not None and observed_ts <= previous_ts)
                        )
                    ):
                        self._last_code[record_key] = code
                        self._last_observed_ts[record_key] = observed_ts
                        return code
            except Exception as exc:  # keep response bodies and codes out of logs
                last_error = type(exc).__name__
            time.sleep(min(self.interval, max(0.1, deadline - time.time())))
        suffix = f" ({last_error})" if last_error else ""
        raise OtpTimeout(f"OTP timeout for {_redact_email(email)} after {self.timeout}s{suffix}")

    def close(self) -> None:
        session = self._session
        self._session = None
        if session is not None:
            close = getattr(session, "close", None)
            if callable(close):
                close()

    def _fetch(self, record: MailboxRecord, *, after_ts: float | None) -> tuple[str | None, float | None]:
        response = self._session.get(
            record.code_url,
            headers={
                "Accept": "application/json,text/plain,text/html,*/*",
                "User-Agent": "codex-protocol-adapter/1.0",
            },
            timeout=20,
            allow_redirects=True,
        )
        if response.status_code != 200:
            raise RuntimeError(f"mail endpoint status={response.status_code}")
        final_origin = _origin(str(getattr(response, "url", "") or record.code_url))
        if final_origin != _origin(record.code_url):
            raise RuntimeError("mail endpoint redirected across origins")
        try:
            payload = response.json()
        except (TypeError, ValueError):
            payload = None
        if payload is not None:
            code, timestamp = _walk_json_for_code(payload, after_ts)
            if code:
                return code, timestamp
        return _extract_text_code(response.text), None


__all__ = ["CodeUrlOtpProvider", "MailboxRecord", "OtpTimeout"]
