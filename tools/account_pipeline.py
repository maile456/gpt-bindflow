"""Email-change request primitives used by the standalone workbench.

This module contains only the surface consumed by ``backend_runtime.pipeline_ops``:
stage metadata, redaction helpers, session validation, the email-change request
sequence, and its dry-run description. It has no batch CLI, promotion query,
credential-file loader, or external protocol-login runtime dependency.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover - dry-run remains available
    requests = None

from .codex_protocol_login import CodeUrlOtpProvider, MailboxRecord


DEFAULT_COUNTRY = "JP"  # Wire-compatible option default; no promotion API is present.
STAGES = ("login", "change")
CHATGPT_ORIGIN = "https://chatgpt.com"
ACCOUNT_API_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/151.0.0.0 Safari/537.36"
)
CHANGE_PATHS = {
    "eligibility": "/backend-api/accounts/change_email/eligibility",
    "mfa_info": "/backend-api/accounts/mfa_info",
    "begin": "/backend-api/accounts/change_email/begin",
    "verify": "/backend-api/accounts/change_email/verify",
}
SENSITIVE_KEY_RE = re.compile(
    r"(?:authorization|cookie|token|secret|password|passwd|otp|code|csrf|session|sid|api[-_]?key|account[-_]?id|device[-_]?id|email)",
    re.IGNORECASE,
)


class PipelineInputError(ValueError):
    """Invalid local pipeline input."""


@dataclass(frozen=True)
class AccountPair:
    source: MailboxRecord
    replacement: MailboxRecord | None


def redact_email(value: Any) -> str:
    text = str(value or "").strip()
    if "@" not in text:
        return "<EMAIL>"
    local, domain = text.split("@", 1)
    return f"{(local[:1] or '*')}***@{domain}"


def redact_url(value: Any) -> str:
    try:
        parsed = urlparse(str(value or ""))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "<URL>"
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{parsed.hostname}{port}{parsed.path or '/'}"
    except Exception:
        return "<URL>"


def redact_proxy(value: Any) -> str:
    try:
        parsed = urlparse(str(value or ""))
        if parsed.scheme not in {"http", "https", "socks5", "socks5h"} or not parsed.hostname:
            return "<PROXY>"
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{parsed.hostname}{port}"
    except Exception:
        return "<PROXY>"


def redact_text(value: Any, limit: int = 240) -> str:
    text = str(value or "")
    text = re.sub(r"\b[^\s@<>]+@[^\s@<>]+\.[A-Za-z]{2,}\b", "<EMAIL>", text)
    text = re.sub(r"https?://[^\s\"'<>]+", "<URL>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d{6}\b", "<OTP>", text)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}\b", "<JWT>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <TOKEN>", text)
    text = re.sub(
        r"(?i)\b(?:cookie|authorization|token|secret|password|passwd|totp|otp)\s*[:=]\s*[^\s,;]+",
        "<REDACTED>",
        text,
    )
    text = re.sub(r"\b[A-Za-z0-9_-]{40,}\b", "<DYNAMIC>", text)
    return text[: max(0, int(limit))]


def safe_value(value: Any, key: str = "", depth: int = 0) -> Any:
    # ``error_code`` is a locally-derived, finite classification (for
    # example ``email_already_linked``), not a credential/code value.  Keep it
    # visible so callers can branch on a failed stage without inspecting a
    # raw response body.
    if str(key or "").casefold() not in {"error_code", "status_code"} and SENSITIVE_KEY_RE.search(key):
        return "<REDACTED>"
    if depth > 5:
        return "<NESTED>"
    if isinstance(value, dict):
        return {str(k): safe_value(v, str(k), depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [safe_value(item, key, depth + 1) for item in value[:40]]
    if isinstance(value, str):
        return redact_text(value, 300)
    return value


def validate_session(session: dict[str, str] | None) -> list[str]:
    if not session:
        return ["session entry"]
    missing = [name for name, value in (
        ("Cookie or access_token", session.get("cookie") or session.get("access_token")),
        ("account_id", session.get("account_id")),
        ("device_id", session.get("device_id")),
        ("session_id", session.get("session_id")),
    ) if not value]
    return missing


def build_headers(session: dict[str, str], path: str) -> dict[str, str]:
    missing = validate_session(session)
    if missing:
        raise PipelineInputError(f"session is missing: {', '.join(missing)}")
    headers = {
        "Accept": "*/*",
        "Accept-Language": "zh-CN",
        "Content-Type": "application/json",
        "OAI-Client-Build-Number": session.get("client_build", ""),
        "OAI-Client-Version": session.get("client_version", ""),
        "OAI-Device-Id": session["device_id"],
        "OAI-Language": "zh-CN",
        "OAI-Session-Id": session["session_id"],
        "Origin": CHATGPT_ORIGIN,
        "Referer": f"{CHATGPT_ORIGIN}/",
        "ChatGPT-Account-Id": session["account_id"],
        "X-OpenAI-Target-Path": path,
        "X-OpenAI-Target-Route": path,
    }
    # The observation marker is a browser-generated, request-scoped value.
    # Keep it opt-in: an old HAR value is not a valid substitute for a live
    # page-generated token.  The session field wins over the process setting
    # so concurrent accounts can carry independent values.
    client_observation = str(
        session.get("client_observation")
        or os.environ.get("X_OAI_IS_CLIENT_OBSERVATION", "")
    ).strip()
    if client_observation:
        headers["X-OAI-Is-Client-Observation"] = client_observation
    if session.get("cookie"):
        headers["Cookie"] = session["cookie"]
    if session.get("access_token"):
        token = session["access_token"]
        headers["Authorization"] = token if token.lower().startswith("bearer ") else f"Bearer {token}"
    return {key: value for key, value in headers.items() if value}


def proxy_config(proxy: str | None) -> dict[str, str] | None:
    if not proxy:
        return None
    return {"http": proxy, "https": proxy}


def _transient_transport_error(exc: BaseException) -> bool:
    """Recognize connection failures that can be retried before a response."""
    if requests is not None:
        request_errors = tuple(
            item for item in (
                getattr(requests.exceptions, "SSLError", None),
                getattr(requests.exceptions, "ConnectionError", None),
                getattr(requests.exceptions, "Timeout", None),
            ) if isinstance(item, type)
        )
        if request_errors and isinstance(exc, request_errors):
            return True
    text = str(exc or "").casefold()
    return any(marker in text for marker in (
        "curl: (35)", "ssl_error_syscall", "ssl_connect",
        "connection closed abruptly", "connection reset", "timed out",
    ))


def response_summary(response: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {"status": getattr(response, "status_code", None)}
    try:
        payload = response.json()
    except Exception:
        payload = None
    if isinstance(payload, dict):
        summary["keys"] = sorted(str(key) for key in payload.keys())[:40]
        for key in ("success", "eligible", "status", "state"):
            if key in payload and isinstance(payload[key], (bool, int, float, str)):
                summary[key] = safe_value(payload[key], key)
        # Keep actionable server diagnostics visible to the workbench while
        # scrubbing account identifiers, URLs, OTPs, and credential-shaped
        # values.  OpenAI commonly returns ``detail`` as either a string or a
        # small object (for example ``{message, code}``) on 4xx responses.
        detail = payload.get("detail")
        if isinstance(detail, dict):
            safe_detail = safe_value(detail, "detail")
            if safe_detail:
                summary["detail"] = safe_detail
        elif isinstance(detail, (str, int, float, bool)):
            summary["detail"] = safe_value(detail, "detail")
        for key in ("code", "error", "message", "reason"):
            if key in payload and isinstance(payload[key], (bool, int, float, str)):
                summary[key] = safe_value(payload[key], key)
        # Reduce common account-endpoint errors to stable, non-sensitive
        # categories for the UI.  The raw response body is never returned.
        marker_parts: list[str] = []

        def collect_markers(value: Any, depth: int = 0) -> None:
            if depth > 4 or len(marker_parts) >= 40:
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    marker_parts.append(str(key).casefold())
                    collect_markers(item, depth + 1)
            elif isinstance(value, list):
                for item in value[:20]:
                    collect_markers(item, depth + 1)
            elif isinstance(value, (str, int, float, bool)):
                marker_parts.append(str(value).casefold())

        collect_markers(payload)
        markers = " ".join(marker_parts)
        if (
            "email_already_linked" in markers
            or "already linked" in markers
            or "already_linked" in markers
        ):
            summary["error_code"] = "email_already_linked"
        elif (
            "reauth_required" in markers
            or "recent authentication" in markers
            or "recent_authentication" in markers
            or summary.get("status") == 401
        ):
            summary["error_code"] = "reauth_required"
    return summary


def _request(session: Any, method: str, path: str, session_data: dict[str, str], proxy: str | None, timeout: float, body: dict[str, Any] | None = None) -> Any:
    if requests is None:
        raise RuntimeError("live stages require the Python requests package")
    headers = build_headers(session_data, path)
    headers.update({
        "User-Agent": ACCOUNT_API_USER_AGENT,
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })
    return session.request(
        method,
        f"{CHATGPT_ORIGIN}{path}",
        headers=headers,
        json=body,
        timeout=timeout,
        proxies=proxy_config(proxy),
        allow_redirects=True,
    )


def run_change_email(
    source: MailboxRecord,
    replacement: MailboxRecord,
    session_data: dict[str, str] | None,
    otp_provider: CodeUrlOtpProvider,
    proxy: str | None,
    timeout: float,
    allow_untimestamped_otp: bool = False,
    reauth_callback: Callable[[], dict[str, str] | None] | None = None,
) -> dict[str, Any]:
    if source.email.casefold() == replacement.email.casefold():
        return {"ok": False, "status": "same_email"}
    missing = validate_session(session_data)
    if missing:
        return {"ok": False, "status": "missing_session", "missing": missing}
    http = requests.Session() if requests is not None else None
    reauth_attempted = False

    def request_with_reauth(
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        allow_reauth: bool = True,
    ) -> tuple[Any, str | None]:
        """Make one account request and recover a stale web session once.

        A 401 from the account-management endpoints means the short-lived web
        session has lost its recent-auth marker.  The callback owns mailbox
        OTP handling and returns fresh session fields; this function only
        retries the same idempotent request once with those fields.  The
        verify request deliberately opts out because it already consumes the
        replacement mailbox OTP transaction.
        """
        nonlocal reauth_attempted
        response = None
        for attempt in range(3):
            try:
                response = _request(http, method, path, session_data, proxy, timeout, body)
                break
            except Exception as exc:
                if not _transient_transport_error(exc) or attempt >= 2:
                    raise
                time.sleep((1.5, 3.0, 5.0)[attempt])
        if response is None:
            raise RuntimeError("account_request_no_response")
        if (
            getattr(response, "status_code", None) != 401
            or not allow_reauth
            or reauth_callback is None
            or reauth_attempted
        ):
            return response, None
        reauth_attempted = True
        try:
            refreshed = reauth_callback()
        except Exception as exc:
            return response, type(exc).__name__
        if not isinstance(refreshed, dict) or validate_session(refreshed):
            return response, "invalid_session"
        session_data.clear()
        session_data.update({str(key): str(value or "") for key, value in refreshed.items()})
        retry = None
        for attempt in range(3):
            try:
                retry = _request(http, method, path, session_data, proxy, timeout, body)
                break
            except Exception as exc:
                if not _transient_transport_error(exc) or attempt >= 2:
                    raise
                time.sleep((1.5, 3.0, 5.0)[attempt])
        if retry is None:
            raise RuntimeError("account_request_no_response")
        return retry, None

    try:
        eligibility, reauth_error = request_with_reauth(
            "GET", CHANGE_PATHS["eligibility"]
        )
        if reauth_error:
            return {
                "ok": False,
                "status": "reauth_failed",
                "error": reauth_error,
                "response": response_summary(eligibility),
            }
        if not getattr(eligibility, "ok", False):
            return {"ok": False, "status": "eligibility_http_error", "response": response_summary(eligibility)}
        try:
            eligibility_payload = eligibility.json()
        except Exception:
            eligibility_payload = {}
        if not isinstance(eligibility_payload, dict) or eligibility_payload.get("eligible") is not True:
            status = "not_eligible" if isinstance(eligibility_payload, dict) and eligibility_payload.get("eligible") is False else "eligibility_unconfirmed"
            return {"ok": False, "status": status, "response": response_summary(eligibility)}

        mfa_info, reauth_error = request_with_reauth(
            "GET", CHANGE_PATHS["mfa_info"]
        )
        if reauth_error:
            return {
                "ok": False,
                "status": "reauth_failed",
                "error": reauth_error,
                "response": response_summary(mfa_info),
            }
        if not getattr(mfa_info, "ok", False):
            return {"ok": False, "status": "mfa_http_error", "response": response_summary(mfa_info)}

        begin_ts = time.time()
        begun, reauth_error = request_with_reauth(
            "POST", CHANGE_PATHS["begin"], {"email": replacement.email}
        )
        if reauth_error:
            return {
                "ok": False,
                "status": "reauth_failed",
                "error": reauth_error,
                "response": response_summary(begun),
            }
        if not getattr(begun, "ok", False):
            summary = response_summary(begun)
            status = (
                "email_already_linked"
                if summary.get("error_code") == "email_already_linked"
                else "begin_http_error"
            )
            return {"ok": False, "status": status, "response": summary}
        try:
            begin_payload = begun.json()
        except Exception:
            begin_payload = {}
        if not isinstance(begin_payload, dict) or begin_payload.get("success") is not True:
            return {"ok": False, "status": "begin_rejected", "response": response_summary(begun)}

        otp_after_ts = None if allow_untimestamped_otp else begin_ts
        code = otp_provider(replacement.email, after_ts=otp_after_ts)
        verified = None
        for attempt in range(3):
            try:
                verified = _request(
                    http,
                    "POST",
                    CHANGE_PATHS["verify"],
                    session_data,
                    proxy,
                    timeout,
                    {"email": replacement.email, "code": code},
                )
                break
            except Exception as exc:
                if not _transient_transport_error(exc) or attempt >= 2:
                    raise
                time.sleep((1.5, 3.0, 5.0)[attempt])
        if verified is None:
            raise RuntimeError("account_verify_no_response")
        if not getattr(verified, "ok", False):
            return {"ok": False, "status": "verify_http_error", "response": response_summary(verified)}
        try:
            verify_payload = verified.json()
        except Exception:
            verify_payload = {}
        if not isinstance(verify_payload, dict) or verify_payload.get("success") is not True:
            return {"ok": False, "status": "verify_rejected", "response": response_summary(verified)}
        return {"ok": True, "status": "changed", "response": response_summary(verified)}
    except Exception as exc:
        return {"ok": False, "status": "exception", "error": type(exc).__name__}
    finally:
        if http is not None:
            http.close()


def dry_run_stage(
    stage: str,
    pair: AccountPair,
    *,
    country: str,
    require_phone: bool,
) -> dict[str, Any]:
    """Describe a supported standalone stage without making network calls."""
    del country  # Retained in the public signature for pipeline compatibility.
    if stage == "login":
        return {
            "mode": "dry-run",
            "runtime": "embedded-auth-flow",
            "source_email": redact_email(pair.source.email),
            "credentials": ["password", "totp"],
            "email_otp": "auto-code-url",
            "phone_verification": "required" if require_phone else "skipped",
            "output": "worker-memory-only",
        }
    if stage == "change":
        return {
            "mode": "dry-run",
            "source_email": redact_email(pair.source.email),
            "replacement_email": redact_email(pair.replacement.email if pair.replacement else ""),
            "otp": "auto-code-url",
            "requests": [
                {"method": "GET", "path": CHANGE_PATHS["eligibility"]},
                {"method": "GET", "path": CHANGE_PATHS["mfa_info"]},
                {"method": "POST", "path": CHANGE_PATHS["begin"], "body": {"email": "<EMAIL>"}},
                {"method": "POST", "path": CHANGE_PATHS["verify"], "body": {"email": "<EMAIL>", "code": "<OTP>"}},
            ],
        }
    raise PipelineInputError(f"unsupported email-change stage: {stage}")


__all__ = [
    "AccountPair",
    "DEFAULT_COUNTRY",
    "PipelineInputError",
    "STAGES",
    "dry_run_stage",
    "redact_email",
    "redact_proxy",
    "redact_text",
    "redact_url",
    "run_change_email",
    "safe_value",
    "validate_session",
]
