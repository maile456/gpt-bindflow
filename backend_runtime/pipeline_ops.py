"""Server-side account pipeline orchestration.

The Vue workbench submits login credentials, replacement-mailbox text, and run
options to this module.  Source accounts use
``email----password----BASE32_TOTP_SECRET`` while replacement mailboxes use
``email----https://code-url``.  The module owns validation, background
execution, progress snapshots, redacted logs, and the optional promotion
export.  Raw mailbox URLs and credentials are kept only in worker-local objects
while a run is executing; every public snapshot is scrubbed before it is
returned to the API layer.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlparse

# This module is migrated from ``python-register/webui/pipeline_ops.py``.
# Artifacts now live under the standalone application root, so neither imports
# nor runtime output depend on the former parent project.
WORKSPACE_ROOT = Path(__file__).resolve().parents[1]

from tools import account_pipeline as core  # noqa: E402
from tools.codex_protocol_login import CodeUrlOtpProvider, MailboxRecord  # noqa: E402
from .auth_flow import AuthFlow  # noqa: E402
from .config import Config  # noqa: E402

from . import account_ops, db  # noqa: E402

logger = logging.getLogger("webui.account_pipeline")

# Kept as a compatibility constant for older API clients.  The WebUI is an
# execution-only workbench, so a second confirmation field is not required.
RUN_CONFIRMATION = "RUN_ACCOUNT_PIPELINE"
VALID_MODES = {"dry-run", "execute"}
VALID_EXPORTS = {"none", "json", "jsonl", "csv"}
VALID_STAGES = set(core.STAGES)
MAX_MAILBOXES = 500
MAX_RUNS = 100

# A protocol login can fail transiently while the upstream auth transaction is
# being created.  Keep retries bounded so a terminal account error never turns
# into an unbounded worker, and so the following pipeline stages receive a
# deterministic result.
LOGIN_MAX_ATTEMPTS = 4
_LOGIN_RETRY_DELAYS = {
    "invalid_state": (1.0, 2.0, 4.0),
    "rate_limit": (2.0, 5.0, 10.0),
    "cloudflare": (2.0, 5.0, 10.0),
    "tls": (2.0, 5.0, 10.0),
}

_EMAIL_RE = re.compile(r"^[^<>:\"/\\|?*\s@]+@[^<>:\"/\\|?*\s@]+\.[^<>:\"/\\|?*\s@]+$")
_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
_SOURCE_OTP_URL_TEMPLATE = "http://127.0.0.1:3211/api/mail/latest?email={email}"


class PipelineValidationError(ValueError):
    """A client-correctable pipeline request error."""


@dataclass(frozen=True)
class LoginCredential:
    email: str
    password: str = field(repr=False)
    totp_secret: str = field(repr=False)

    def __repr__(self) -> str:
        return f"LoginCredential(email={mask_email(self.email)!r}, password=<REDACTED>, totp_secret=<REDACTED>)"


@dataclass(frozen=True)
class PipelinePair:
    source: LoginCredential
    replacement: MailboxRecord | None


@dataclass
class _Run:
    run_id: str
    mode: str
    stages: tuple[str, ...]
    country: str
    concurrency: int
    export_format: str
    offers_only: bool
    total: int
    created_at: float = field(default_factory=time.time)
    started_at: float = 0.0
    finished_at: float = 0.0
    state: str = "queued"
    message: str = "等待执行"
    completed: int = 0
    succeeded: int = 0
    planned: int = 0
    failed: int = 0
    results: list[dict[str, Any] | None] = field(default_factory=list)
    logs: list[dict[str, Any]] = field(default_factory=list)
    export_bytes: bytes | None = None
    export_filename: str = ""
    export_count: int = 0
    export_media_type: str = "application/octet-stream"
    access_token_export_requested: bool = False
    access_token_rows: list[dict[str, Any] | None] = field(default_factory=list, repr=False)
    log_path: str = ""
    error: str = ""
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)


_runs: dict[str, _Run] = {}
_runs_lock = threading.RLock()


def mask_email(value: Any) -> str:
    text = str(value or "").strip()
    if "@" not in text:
        return "<EMAIL>"
    local, domain = text.split("@", 1)
    if not local:
        return f"***@{domain}"
    if "***" in local:
        return f"{local}@{domain}"
    return f"{local[:1]}***{local[-1:] if len(local) > 1 else ''}@{domain}"


def _redact_text(value: Any, limit: int = 300) -> str:
    text = str(value or "")
    text = re.sub(r"\b[^\s@<>]+@[^\s@<>]+\.[A-Za-z]{2,}\b", "<EMAIL>", text)
    text = re.sub(r"https?://[^\s\"'<>]+", "<URL>", text, flags=re.IGNORECASE)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <TOKEN>", text)
    sensitive_key = (
        r"(?:authorization|cookie|(?:access|refresh|id)[_-]?token|token|"
        r"secret|password|passwd|totp|otp|csrf|api[-_]?key|"
        r"session(?:[_-]?(?:id|token))?)"
    )
    # Cover plain assignments as well as JSON/Python repr forms such as
    # ``'access_token': '...'``.  The value arm stays bounded to one scalar.
    text = re.sub(
        rf"(?ix)(?<![\w-])[\"']?{sensitive_key}[\"']?\s*[:=]\s*"
        rf"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}}\]]+)",
        "<REDACTED>",
        text,
    )
    # Also cover log prose such as ``TOTP ABC...`` without a colon/equal sign.
    text = re.sub(
        rf"(?i)(?<![\w-]){sensitive_key}\s+(?:is\s+)?[A-Za-z0-9._~+/=-]{{4,}}",
        "<REDACTED>",
        text,
    )
    text = re.sub(r"\b\d{4,8}\b", "<OTP>", text)
    text = re.sub(r"(?i)\b[A-Z2-7]{16,}\b", "<SECRET>", text)
    text = re.sub(
        r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
        "<DYNAMIC>",
        text,
    )
    text = re.sub(r"\b[A-Za-z0-9_-]{32,}\b", "<DYNAMIC>", text)
    return text[:limit]


def _safe_value(value: Any, key: str = "", depth: int = 0) -> Any:
    """Recursively redact response data without leaking credential-shaped keys."""
    key_text = str(key or "")
    # These two fields are finite server-side classifications, not credential
    # or OTP material.  Keep them visible so the UI can render actionable
    # failure states without exposing the raw response body.
    if key_text.casefold() not in {"error_code", "status_code"} and re.search(
        r"(?:authorization|cookie|token|secret|password|passwd|otp|code|csrf|session|sid|api[-_]?key)",
        key_text,
        re.I,
    ):
        return "<REDACTED>"
    if depth > 6:
        return "<NESTED>"
    if isinstance(value, dict):
        return {str(k): _safe_value(v, str(k), depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_value(item, key_text, depth + 1) for item in list(value)[:60]]
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _redact_text(value)


def _parse_mailbox_text(value: Any, *, name: str, required: bool = True) -> list[MailboxRecord]:
    if value is None:
        value = ""
    if isinstance(value, (list, tuple)):
        lines = [str(item or "").strip() for item in value]
    else:
        lines = str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    records: list[MailboxRecord] = []
    seen: set[str] = set()
    errors: list[str] = []
    for line_no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        delimiter = "----" if "----" in line else "====" if "====" in line else ""
        if not delimiter:
            errors.append(f"{name} 第 {line_no} 行格式无效")
            continue
        email, code_url = (part.strip() for part in line.split(delimiter, 1))
        parsed = urlparse(code_url)
        if not _EMAIL_RE.fullmatch(email):
            errors.append(f"{name} 第 {line_no} 行邮箱格式无效")
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            errors.append(f"{name} 第 {line_no} 行取码地址必须是 HTTP(S)")
            continue
        key = email.casefold()
        if key in seen:
            errors.append(f"{name} 第 {line_no} 行邮箱重复: {mask_email(email)}")
            continue
        seen.add(key)
        records.append(MailboxRecord(email=email.lower(), code_url=code_url))
    if errors:
        # Keep validation feedback bounded and never echo the submitted URL.
        suffix = f"；另有 {len(errors) - 20} 个问题" if len(errors) > 20 else ""
        raise PipelineValidationError("；".join(errors[:20]) + suffix)
    if required and not records:
        raise PipelineValidationError(f"{name} 不能为空")
    if len(records) > MAX_MAILBOXES:
        raise PipelineValidationError(f"{name} 最多支持 {MAX_MAILBOXES} 条")
    return records


def _parse_login_credentials(value: Any) -> list[LoginCredential]:
    """Parse source-account password/TOTP rows without echoing either secret."""
    if value is None:
        value = ""
    if isinstance(value, (list, tuple)):
        lines = [str(item or "").strip() for item in value]
    else:
        lines = str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")

    records: list[LoginCredential] = []
    seen: set[str] = set()
    errors: list[str] = []
    for line_no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        delimiter = "----" if "----" in line else "====" if "====" in line else ""
        first = line.find(delimiter) if delimiter else -1
        last = line.rfind(delimiter) if delimiter else -1
        if not delimiter or first <= 0 or last <= first:
            errors.append(f"login_mailboxes 第 {line_no} 行格式无效，应为邮箱----密码----TOTP密钥")
            continue

        email = line[:first].strip().lower()
        password = line[first + len(delimiter):last].strip()
        secret = line[last + len(delimiter):].strip()
        if not _EMAIL_RE.fullmatch(email):
            errors.append(f"login_mailboxes 第 {line_no} 行邮箱格式无效")
            continue
        if not password:
            errors.append(f"login_mailboxes 第 {line_no} 行密码为空")
            continue
        if len(password) > 4096:
            errors.append(f"login_mailboxes 第 {line_no} 行密码过长")
            continue
        try:
            normalized_secret = db.normalize_totp_secret(secret)
        except (TypeError, ValueError):
            errors.append(f"login_mailboxes 第 {line_no} 行 TOTP 密钥格式无效")
            continue
        if not normalized_secret:
            errors.append(f"login_mailboxes 第 {line_no} 行 TOTP 密钥为空")
            continue
        key = email.casefold()
        if key in seen:
            errors.append(f"login_mailboxes 第 {line_no} 行邮箱重复: {mask_email(email)}")
            continue
        seen.add(key)
        records.append(LoginCredential(email, password, normalized_secret))

    if errors:
        suffix = f"；另有 {len(errors) - 20} 个问题" if len(errors) > 20 else ""
        raise PipelineValidationError("；".join(errors[:20]) + suffix)
    if not records:
        raise PipelineValidationError("login_mailboxes 不能为空")
    if len(records) > MAX_MAILBOXES:
        raise PipelineValidationError(f"login_mailboxes 最多支持 {MAX_MAILBOXES} 条")
    return records


def _parse_stages(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        values = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set)):
        values = [str(part or "").strip().lower() for part in value if str(part or "").strip()]
    else:
        values = []
    if not values:
        raise PipelineValidationError("stages 至少选择一个阶段")
    unknown = [item for item in values if item not in VALID_STAGES]
    if unknown:
        raise PipelineValidationError("未知阶段: " + ", ".join(unknown[:5]))
    # The dependency order is fixed even if the UI sends a different order.
    return tuple(stage for stage in core.STAGES if stage in set(values))


def _parse_proxy_pool(value: Any, *, name: str) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        raw_values = [str(item or "").strip() for item in value]
    else:
        raw_values = str(value).replace("\r\n", "\n").replace("\r", "\n").replace(",", "\n").split("\n")
        raw_values = [item.strip() for item in raw_values]
    result: list[str] = []
    for line_no, item in enumerate(raw_values, 1):
        if not item or item.startswith("#"):
            continue
        parsed = urlparse(item)
        if parsed.scheme.lower() not in _PROXY_SCHEMES or not parsed.hostname:
            raise PipelineValidationError(f"{name} 第 {line_no} 行代理地址无效")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise PipelineValidationError(f"{name} 第 {line_no} 行端口无效") from exc
        result.append(item)
    if len(result) > 5000:
        raise PipelineValidationError(f"{name} 最多支持 5000 个代理")
    return result


class _RoundRobin:
    def __init__(self, values: Iterable[str]):
        self.values = list(values)
        self.index = 0
        self.lock = threading.Lock()

    def next(self) -> str | None:
        with self.lock:
            if not self.values:
                return None
            value = self.values[self.index % len(self.values)]
            self.index += 1
            return value


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _environment_proxy() -> str | None:
    """Return the configured process proxy for protocol stages.

    ``account_ops`` deliberately disables implicit environment proxies when it
    builds an HTTP session.  The web workbench still needs a predictable way to
    use the operator's local proxy without copying that value into every
    mailbox request, so resolve the conventional variables once per worker.
    ``NO_PROXY`` is intentionally ignored here: ChatGPT and the mailbox API
    must use the same configured egress for a pipeline run.
    """
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        value = str(os.environ.get(key) or "").strip()
        if value:
            parsed = urlparse(value)
            if parsed.scheme.lower() in _PROXY_SCHEMES and parsed.hostname:
                return value
    return None


def _source_otp_url(email: str) -> str:
    """Build the local source-mail OTP endpoint used only when auth requests it."""
    template = str(
        os.environ.get("ACCOUNT_PIPELINE_SOURCE_OTP_URL_TEMPLATE")
        or _SOURCE_OTP_URL_TEMPLATE
    ).strip()
    value = template.replace("{email}", quote(str(email or "").strip(), safe=""))
    parsed = urlparse(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError("source_otp_url_template_invalid")
    return value


def validate_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise PipelineValidationError("请求体必须是 JSON 对象")
    # The workbench is configured for live execution.  Keep the explicit
    # ``dry-run`` mode available for tests/legacy callers, but do not turn a
    # missing mode into a server-side plan by default.
    mode = str(payload.get("mode") or "execute").strip().lower()
    if mode not in VALID_MODES:
        raise PipelineValidationError("mode 必须是 dry-run 或 execute")
    stages = _parse_stages(payload.get("stages"))
    login = _parse_login_credentials(payload.get("login_mailboxes"))
    change_required = "change" in stages
    change = _parse_mailbox_text(payload.get("change_mailboxes"), name="change_mailboxes", required=change_required)
    if change_required and len(login) != len(change):
        raise PipelineValidationError(f"登录与换绑邮箱数量必须一致（{len(login)} vs {len(change)}）")
    if change_required:
        source_set = {record.email.casefold() for record in login}
        overlap = source_set & {record.email.casefold() for record in change}
        if overlap:
            raise PipelineValidationError("源邮箱与换绑邮箱不能相同")
    try:
        concurrency = int(payload.get("concurrency", 1))
    except (TypeError, ValueError) as exc:
        raise PipelineValidationError("concurrency 必须是整数") from exc
    if not 1 <= concurrency <= 32:
        raise PipelineValidationError("concurrency 必须在 1-32 之间")
    country = str(payload.get("country") or core.DEFAULT_COUNTRY).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        raise PipelineValidationError("country 必须是两位字母代码")
    export_format = str(payload.get("export_format") or "none").strip().lower()
    if export_format not in VALID_EXPORTS:
        raise PipelineValidationError("export_format 必须是 none/json/jsonl/csv")
    if export_format != "none" and "promotions" not in stages:
        raise PipelineValidationError("优惠导出需要选择 promotions 阶段")
    def bounded_number(key: str, default: float, low: float, high: float, integer: bool = False) -> float | int:
        try:
            number = int(payload.get(key, default)) if integer else float(payload.get(key, default))
        except (TypeError, ValueError) as exc:
            raise PipelineValidationError(f"{key} 数值无效") from exc
        if not low <= number <= high:
            raise PipelineValidationError(f"{key} 必须在 {low:g}-{high:g} 之间")
        return number
    otp_timeout = int(bounded_number("otp_timeout", 180, 10, 600, integer=True))
    poll_interval = float(bounded_number("poll_interval", 3.0, 0.5, 60.0))
    timeout = float(bounded_number("timeout", 30.0, 5.0, 180.0))
    offer_keys = payload.get("offer_keys", payload.get("offer_key", []))
    if isinstance(offer_keys, str):
        offer_keys = [item.strip() for item in offer_keys.split(",") if item.strip()]
    elif isinstance(offer_keys, (list, tuple)):
        offer_keys = [str(item).strip() for item in offer_keys if str(item).strip()]
    else:
        offer_keys = []
    if len(offer_keys) > 100:
        raise PipelineValidationError("offer_keys 最多 100 个")
    proxy_pool = _parse_proxy_pool(payload.get("proxy_pool"), name="proxy_pool")
    promotions_proxy_pool = _parse_proxy_pool(
        payload.get("promotions_proxy_pool", payload.get("promotion_proxy_pool")),
        name="promotions_proxy_pool",
    )
    # The existing desktop setup exposes a local proxy through the standard
    # process environment.  Resolve it server-side so execute mode reaches the
    # same network path as the rest of the WebUI even when the form is blank.
    # An explicit pool always wins.
    if mode == "execute" and not proxy_pool:
        configured = _environment_proxy()
        if configured:
            proxy_pool = [configured]
    if mode == "execute" and not promotions_proxy_pool and proxy_pool:
        promotions_proxy_pool = list(proxy_pool)
    # Credential exports are opt-in.  ``access_token_export`` is retained as
    # the wire-compatible flag used by older clients; the optional mode makes
    # it possible for a caller to request the new-account credential view
    # without having to know that implementation detail.
    credential_export_mode = str(
        payload.get("credential_export_mode")
        or payload.get("credential_export_type")
        or ""
    ).strip().lower()
    mode_aliases = {
        "token": "access_token",
        "access-token": "access_token",
        "access_token": "access_token",
        "credential": "new_account_credentials",
        "credentials": "new_account_credentials",
        "new-account": "new_account_credentials",
        "new_account": "new_account_credentials",
        "new-credentials": "new_account_credentials",
        "new_credentials": "new_account_credentials",
        "new-account-credentials": "new_account_credentials",
        "new_account_credentials": "new_account_credentials",
    }
    if credential_export_mode:
        credential_export_mode = mode_aliases.get(credential_export_mode, credential_export_mode)
        if credential_export_mode not in {"access_token", "new_account_credentials"}:
            raise PipelineValidationError(
                "credential_export_mode 必须是 access_token 或 new_account_credentials"
            )
    access_token_export = _as_bool(payload.get("access_token_export"), default=False)
    if credential_export_mode:
        access_token_export = True
    return {
        "mode": mode,
        "stages": stages,
        "login": login,
        "change": change,
        "concurrency": concurrency,
        "country": country,
        "proxy_pool": proxy_pool,
        "promotions_proxy_pool": promotions_proxy_pool,
        "export_format": export_format,
        "offers_only": _as_bool(payload.get("offers_only")),
        "otp_timeout": otp_timeout,
        "poll_interval": poll_interval,
        "timeout": timeout,
        "offer_keys": offer_keys,
        "allow_untimestamped_otp": _as_bool(payload.get("allow_untimestamped_otp")),
        "access_token_export": access_token_export,
        "credential_export_mode": credential_export_mode or "access_token",
    }


def _pairs(options: dict[str, Any]) -> list[PipelinePair]:
    changes = options["change"]
    return [PipelinePair(source, changes[index] if changes else None) for index, source in enumerate(options["login"])]


def _session_from_credential(credential: dict[str, Any] | None, email: str) -> dict[str, str] | None:
    """Convert a WebUI registered row to the account_pipeline session shape."""
    if not isinstance(credential, dict):
        return None
    extra = credential.get("extra") if isinstance(credential.get("extra"), dict) else {}
    access_token = str(credential.get("access_token") or "").strip()
    account_id = str(
        credential.get("account_id")
        or credential.get("accountId")
        or credential.get("chatgpt_account_id")
        or extra.get("account_id")
        or extra.get("accountId")
        or extra.get("chatgpt_account_id")
        or ""
    ).strip()
    session_id = str(
        credential.get("session_id")
        or credential.get("sessionId")
        or credential.get("sid")
        or extra.get("session_id")
        or extra.get("sessionId")
        or extra.get("sid")
        or ""
    ).strip()
    session_token = str(
        credential.get("session_token")
        or credential.get("sessionToken")
        or extra.get("session_token")
        or extra.get("sessionToken")
        or ""
    ).strip()
    client_build = str(
        credential.get("client_build")
        or credential.get("clientBuild")
        or extra.get("client_build")
        or extra.get("clientBuild")
        or ""
    ).strip()
    client_version = str(
        credential.get("client_version")
        or credential.get("clientVersion")
        or extra.get("client_version")
        or extra.get("clientVersion")
        or ""
    ).strip()
    client_observation = str(
        extra.get("client_observation")
        or extra.get("clientObservation")
        or extra.get("x_oai_is_client_observation")
        or extra.get("X_OAI_IS_CLIENT_OBSERVATION")
        or ""
    ).strip()
    if access_token:
        try:
            from . import exporter
            jwt_payload = exporter._decode_jwt_payload(access_token)
            auth = exporter._get_auth(jwt_payload)
            account_id = account_id or str(auth.get("chatgpt_account_id") or auth.get("account_id") or "").strip()
            session_id = session_id or str(jwt_payload.get("session_id") or jwt_payload.get("sid") or "").strip()
        except Exception:
            pass
    # OAI-Session-Id is a browser-generated request correlation UUID rather
    # than an account credential.  Some successful protocol-login responses do
    # not expose the page's value, so create a fresh one for this worker-local
    # account-management session instead of reporting a false missing_session.
    if not session_id:
        session_id = str(uuid.uuid4())
    # AuthFlow stores device_id and cookie_header in first-class columns.
    device_id = str(credential.get("device_id") or extra.get("device_id") or "").strip()
    cookie = str(
        credential.get("cookie")
        or credential.get("cookie_header")
        or extra.get("cookie")
        or ""
    ).strip()
    if not device_id and cookie:
        match = re.search(r"(?:^|;\s*)oai-did=([^;\s]+)", cookie, re.IGNORECASE)
        if match:
            device_id = match.group(1).strip()
    session = {
        "cookie": cookie,
        "access_token": access_token,
        "account_id": account_id,
        "device_id": device_id,
        "session_id": session_id,
        "client_build": client_build,
        "client_version": client_version,
        "client_observation": client_observation,
    }
    # Keep the legacy session shape stable for callers that only supplied an
    # access token.  A real session token is still carried whenever login
    # returned one, which is the path used by the post-change refresh.
    if session_token:
        session["session_token"] = session_token
    if core.validate_session(session):
        return session
    return session


def _reauth_change_session(
    source: LoginCredential,
    *,
    proxy: str,
    otp_timeout: int,
    progress: Any = None,
) -> dict[str, str]:
    """Refresh a stale account-management session with password plus TOTP.

    The replacement-mailbox URL is only for the new-email verification.  A
    stale source session is rebuilt from the same worker-local login material,
    and the resulting credentials are not written to the registered-account
    database or import-source table.
    """
    emit = progress or (lambda *_args, **_kwargs: None)
    emit("reauth", "网页登录态已过期，正在使用密码和 TOTP 重建会话", status="running")
    refreshed = account_ops._login_imported_account(
        {
            "mode": "totp",
            "email": source.email,
            "password": source.password,
            "totp_secret": source.totp_secret,
            "otp_url": _source_otp_url(source.email),
        },
        proxy=proxy,
        otp_timeout=otp_timeout,
        progress=emit,
        persist_credentials=False,
    )
    normalized = _session_from_credential(refreshed, source.email)
    missing = core.validate_session(normalized)
    if missing:
        raise RuntimeError("reauth_session_incomplete")
    emit("reauth", "网页登录态已刷新，将重试换绑资格检查", status="success")
    return normalized


def _refresh_access_token_after_change(
    session: dict[str, str] | None,
    *,
    proxy: str | None,
) -> dict[str, str]:
    """Refresh the current web session once after a verified email change.

    The refresh uses the session-token/cookie already created by login and
    keeps all returned credential fields worker-local.  Callers decide which
    whitelisted field may leave the process through the explicit export route.
    """
    if not isinstance(session, dict):
        return {}
    access_token = str(session.get("access_token") or "").strip()
    session_token = str(session.get("session_token") or "").strip()
    device_id = str(session.get("device_id") or "").strip()
    if not access_token and not session_token:
        return {}
    flow = AuthFlow(Config(proxy=str(proxy or "").strip() or None))
    try:
        refreshed = flow.from_existing_credentials(session_token, access_token, device_id)
        result: dict[str, str] = {}
        for key, value in (
            ("access_token", refreshed.access_token),
            ("session_token", refreshed.session_token),
            ("device_id", refreshed.device_id),
            ("cookie", refreshed.cookie_header),
        ):
            text = str(value or "").strip()
            if text:
                result[key] = text
        return result
    finally:
        try:
            flow.session.close()
        except Exception:
            pass


def _public_stage_result(value: Any) -> Any:
    return _safe_value(value)


def _failure_log_detail(value: Any) -> dict[str, Any]:
    """Extract a bounded, already-sanitized upstream failure summary.

    Protocol helpers already reduce HTTP bodies to a small response summary.
    This function applies the public sanitizer again and copies only the HTTP
    status plus one human-readable message into the persistent event log.
    """
    public = _public_stage_result(value)
    if not isinstance(public, dict):
        return {}
    response = public.get("response")
    response = response if isinstance(response, dict) else {}
    output: dict[str, Any] = {}
    http_status = response.get("status")
    if (
        isinstance(http_status, int)
        and not isinstance(http_status, bool)
        and 100 <= http_status <= 599
    ):
        output["http_status"] = http_status

    detail = response.get("detail")
    candidates: list[Any] = []
    if isinstance(detail, dict):
        candidates.extend((detail.get("message"), detail.get("reason")))
    elif isinstance(detail, str):
        candidates.append(detail)
    candidates.extend((
        response.get("message"),
        response.get("reason"),
        public.get("message"),
        public.get("reason"),
    ))
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        message = _redact_text(candidate, limit=200).strip()
        if message:
            output["upstream_message"] = message
            break
    return output


def _public_row(row: dict[str, Any]) -> dict[str, Any]:
    output: dict[str, Any] = {
        "source_email": mask_email(row.get("source_email")),
        "replacement_email": mask_email(row.get("replacement_email")) if row.get("replacement_email") else None,
        "status": str(row.get("status") or "queued"),
        "message": _redact_text(row.get("message") or ""),
        "stages": {},
    }
    for stage, entry in (row.get("stages") or {}).items():
        if not isinstance(entry, dict):
            output["stages"][stage] = {"status": str(entry)}
            continue
        output["stages"][stage] = {
            "status": str(entry.get("status") or "queued"),
            "result": _public_stage_result(entry.get("result") or {}),
        }
        if entry.get("elapsed_ms") is not None:
            output["stages"][stage]["elapsed_ms"] = int(entry["elapsed_ms"])
    if row.get("promotion") is not None:
        output["promotion"] = _public_stage_result(row.get("promotion"))
    if row.get("started_at"):
        output["started_at"] = row["started_at"]
    if row.get("finished_at"):
        output["finished_at"] = row["finished_at"]
    return output


def _log_event(run: _Run, *, stage: str, status: str, source: str, replacement: str | None = None,
               detail: Any = "", proxy: str | None = None) -> None:
    success_statuses = {"queued", "running", "ok", "success", "changed", "planned"}
    warning_statuses = {"warning", "partial"}
    event = {
        "id": uuid.uuid4().hex,
        "at": time.time(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "stage": stage,
        "status": status,
        "level": "info" if status in success_statuses else "warn" if status in warning_statuses else "error",
        "source_email": mask_email(source),
        "replacement_email": mask_email(replacement) if replacement else None,
        "proxy": core.redact_proxy(proxy) if proxy else None,
        "detail": _redact_text(detail),
    }
    event["message"] = event["detail"]
    with run.lock:
        run.logs.append(event)
        if len(run.logs) > 500:
            del run.logs[:-500]


def _progress_callback(run: _Run, pair: PipelinePair, stage: str, proxy: str | None):
    def emit(phase: str, detail: str, *, status: str = "running", email: str = "", code: str = "") -> None:
        _log_event(run, stage=stage if phase == "login" else phase, status=status,
                   source=pair.source.email, replacement=pair.replacement.email if pair.replacement else None,
                   detail=detail, proxy=proxy)
    return emit


def _login_retry_kind(exc: Exception) -> str | None:
    """Return the small set of login failures that are safe to retry.

    Account credentials and account lifecycle errors are intentionally left
    out.  ``account_ops._error_payload`` is the canonical classifier used by
    the other import worker; the text checks cover protocol clients that raise
    a plain ``RuntimeError`` before that classifier gets a dedicated code.
    """
    if isinstance(exc, account_ops.PasswordLoginError):
        # PasswordLoginError carries stable account-level codes.  Even if a
        # response message happens to mention a transient marker, credentials
        # must remain a single-attempt operation.
        return None

    try:
        code = str(account_ops._error_payload(exc).get("code") or "").upper()
    except Exception:
        code = ""
    if code == "AUTH_INVALID_STATE" or isinstance(exc, account_ops.SignupInvalidStateError):
        return "invalid_state"
    if code == "OPENAI_RATE_LIMITED":
        return "rate_limit"

    message = str(exc or "").casefold()
    if "invalid_state" in message or "sign-in session is no longer valid" in message:
        return "invalid_state"
    if any(marker in message for marker in (
        "rate_limit_exceeded",
        "too many requests",
        "http 429",
        "status code 429",
        "status=429",
    )):
        return "rate_limit"
    if any(marker in message for marker in (
        "cloudflare",
        "just a moment",
        "challenge-platform",
        "cf-chl-",
        "cloudflare 403",
    )):
        return "cloudflare"
    if any(marker in message for marker in (
        "sslerror",
        "ssl_error_syscall",
        "ssl_connect",
        "curl: (35)",
        "connection closed abruptly",
        "tls 瞬断",
    )):
        return "tls"
    return None


def _login_proxy_for_attempt(proxy: str | None) -> str:
    """Materialize a supplied proxy for this login transaction.

    Proxy templates can contain a sticky-session placeholder.  Materializing
    per attempt gives a rebuilt AuthFlow a fresh session while preserving a
    literal proxy when the project proxy helper is unavailable or errors.
    """
    value = str(proxy or "").strip()
    if not value:
        return ""
    picker = getattr(account_ops, "_pick_account_proxy", None)
    if callable(picker):
        try:
            selected = str(picker(value) or "").strip()
            if selected:
                return selected
        except Exception:
            # A proxy formatting failure should not hide the original login
            # result; the AuthFlow can still use the literal supplied value.
            pass
    return value


def _login_with_retries(
    item: dict[str, Any],
    *,
    proxy: str | None,
    otp_timeout: int,
    progress_factory,
) -> tuple[dict[str, Any], int, str]:
    """Run an imported-account login, rebuilding the flow for transient errors."""
    for attempt in range(LOGIN_MAX_ATTEMPTS):
        attempt_proxy = _login_proxy_for_attempt(proxy)
        try:
            credential = account_ops._login_imported_account(
                item,
                proxy=attempt_proxy,
                otp_timeout=otp_timeout,
                progress=progress_factory(attempt_proxy),
                persist_credentials=False,
            )
            return credential, attempt + 1, attempt_proxy
        except Exception as exc:
            kind = _login_retry_kind(exc)
            if kind is None or attempt + 1 >= LOGIN_MAX_ATTEMPTS:
                raise

            next_attempt = attempt + 2
            delay_index = min(attempt, len(_LOGIN_RETRY_DELAYS[kind]) - 1)
            delay = _LOGIN_RETRY_DELAYS[kind][delay_index]
            if kind == "invalid_state":
                detail = (
                    "登录事务临时失效，正在创建全新登录事务重试 "
                    f"（第 {next_attempt}/{LOGIN_MAX_ATTEMPTS} 次）"
                )
                code = "INVALID_STATE_RETRY"
            elif kind == "rate_limit":
                detail = (
                    "登录触发临时限流，正在退避后使用当前代理重试 "
                    f"（第 {next_attempt}/{LOGIN_MAX_ATTEMPTS} 次）"
                )
                code = "RATE_LIMIT_RETRY"
            elif kind == "cloudflare":
                detail = (
                    "登录入口触发 Cloudflare 检查，正在重建会话重试 "
                    f"（第 {next_attempt}/{LOGIN_MAX_ATTEMPTS} 次）"
                )
                code = "CLOUDFLARE_RETRY"
            else:
                detail = (
                    "认证连接发生 TLS 瞬断，正在重建会话并重试 "
                    f"（第 {next_attempt}/{LOGIN_MAX_ATTEMPTS} 次）"
                )
                code = "TLS_RETRY"
            progress_factory(attempt_proxy)(
                "retry", detail, status="warning", code=code,
            )
            time.sleep(delay)
    # The loop either returns or raises.  This is kept for static type checkers
    # and as a guard if the constant is changed incorrectly in the future.
    raise RuntimeError("login retry loop exhausted")


def _run_pair(index: int, pair: PipelinePair, run: _Run, options: dict[str, Any],
              proxy: str | None, promotion_proxy: str | None) -> tuple[int, dict[str, Any]]:
    row: dict[str, Any] = {
        # Result rows are retained by the in-memory registry and later used to
        # build exports; keep identifiers masked at creation time as well as at
        # the API boundary.
        "source_email": mask_email(pair.source.email),
        "replacement_email": mask_email(pair.replacement.email) if pair.replacement else None,
        "status": "running",
        "message": "处理中",
        "started_at": time.time(),
        "stages": {},
    }
    login_failed = False
    credential: dict[str, Any] | None = None
    otp_provider = CodeUrlOtpProvider(
        [pair.replacement] if pair.replacement else [],
        timeout=options["otp_timeout"], interval=options["poll_interval"],
    )
    try:
        for stage in options["stages"]:
            started = time.monotonic()
            _log_event(run, stage=stage, status="running", source=pair.source.email,
                       replacement=pair.replacement.email if pair.replacement else None,
                       detail="开始处理", proxy=promotion_proxy if stage == "promotions" else proxy)
            result: dict[str, Any]
            status: str
            try:
                if options["mode"] == "dry-run":
                    dry_source = MailboxRecord(pair.source.email, "https://login-credential.invalid/")
                    result = core.dry_run_stage(stage, core.AccountPair(dry_source, pair.replacement),
                                                country=options["country"], require_phone=False)
                    status = "planned"
                elif login_failed and stage in {"change", "promotions"}:
                    result = {"ok": False, "status": "blocked_by_login"}
                    status = "blocked_by_login"
                elif stage == "login":
                    item = {
                        "mode": "totp",
                        "email": pair.source.email,
                        "password": pair.source.password,
                        "totp_secret": pair.source.totp_secret,
                        "otp_url": _source_otp_url(pair.source.email),
                    }
                    credential, login_attempts, proxy = _login_with_retries(
                        item,
                        proxy=proxy,
                        otp_timeout=options["otp_timeout"],
                        progress_factory=lambda attempt_proxy: _progress_callback(
                            run, pair, stage, attempt_proxy,
                        ),
                    )
                    result = {"ok": True, "status": "logged_in", "has_access_token": bool(credential.get("access_token")),
                              "has_session_token": bool(credential.get("session_token")), "has_refresh_token": bool(credential.get("refresh_token")),
                              "attempts": login_attempts}
                    status = "ok"
                elif stage == "change":
                    credential = credential or db.get_registered(pair.source.email)
                    session = _session_from_credential(credential, pair.source.email)

                    def reauth_callback() -> dict[str, str] | None:
                        nonlocal credential
                        refreshed_session = _reauth_change_session(
                            pair.source,
                            proxy=proxy or "",
                            otp_timeout=options["otp_timeout"],
                            progress=_progress_callback(run, pair, stage, proxy),
                        )
                        # Keep the in-memory session current for a following
                        # promotions stage without writing it to local storage.
                        credential = dict(credential or {})
                        credential.update(refreshed_session)
                        return refreshed_session

                    result = core.run_change_email(
                        pair.source, pair.replacement, session, otp_provider, proxy,
                        options["timeout"], options["allow_untimestamped_otp"],
                        reauth_callback=reauth_callback,
                    ) if pair.replacement else {"ok": False, "status": "missing_replacement"}
                    status = "ok" if result.get("ok") else str(result.get("status") or "failed")
                    if (
                        options.get("access_token_export")
                        and status == "ok"
                        and str(result.get("status") or "").casefold() == "changed"
                    ):
                        token = str((credential or {}).get("access_token") or "").strip()
                        token_status = "login_token" if token else "unavailable"
                        try:
                            refreshed = _refresh_access_token_after_change(session, proxy=proxy)
                            if refreshed.get("access_token"):
                                session.update(refreshed)
                                credential = dict(credential or {})
                                credential.update(refreshed)
                                token = refreshed["access_token"]
                                token_status = "refreshed"
                        except Exception as exc:
                            logger.info("post-change access token refresh failed: %s", type(exc).__name__)
                        result["credential_available"] = bool(token)
                        result["credential_refresh_status"] = token_status
                        # Keep the source password/TOTP in the same explicit,
                        # worker-local export row.  They are required to build
                        # a reusable new-account credential after the email
                        # address has changed.  The row is deliberately kept
                        # even when the token refresh is unavailable: callers
                        # may choose the credential view independently.
                        if token or pair.replacement:
                            with run.lock:
                                run.access_token_rows[index] = {
                                    "source_email": pair.source.email,
                                    "replacement_email": pair.replacement.email if pair.replacement else "",
                                    "new_account_email": pair.replacement.email if pair.replacement else "",
                                    "password": pair.source.password,
                                    "totp_secret": pair.source.totp_secret,
                                    "access_token": token,
                                    "token_status": token_status,
                                }
                else:  # promotions
                    credential = credential or db.get_registered(pair.source.email)
                    session = _session_from_credential(credential, pair.source.email)
                    result = core.run_promotions(
                        pair.source, session, promotion_proxy, options["country"],
                        options["timeout"], options["offer_keys"],
                    )
                    status = "ok" if result.get("ok") else str(result.get("status") or "failed")
            except Exception as exc:  # never expose exception text or request data
                result = {"ok": False, "status": "exception", "error": type(exc).__name__}
                diagnostic = getattr(exc, "_protocol_login_diagnostic", None)
                if isinstance(diagnostic, dict):
                    # AuthFlow supplies only finite phase/error fields.  Keep
                    # those fields visible while the exception message stays
                    # out of the persisted pipeline log.
                    result.update({
                        key: str(value)[:64]
                        for key, value in diagnostic.items()
                        if key in {"phase", "error_code", "error_type", "mfa_factors"}
                        and value
                    })
                status = "exception"
                if stage == "login":
                    login_failed = True
            if stage == "login" and status not in {"ok", "planned"}:
                login_failed = True
            measured_elapsed = int((time.monotonic() - started) * 1000)
            # A plan is assembled locally by the server and does not measure
            # an account request. Leaving elapsed_ms absent prevents a plan
            # from being rendered as an instantaneous real operation.
            # A blocked dependent stage never issued an account request.  Do
            # not serialize its near-zero worker bookkeeping as a real HTTP
            # measurement; the UI will render this as "not executed".
            elapsed = None if options["mode"] == "dry-run" or status == "blocked_by_login" else measured_elapsed
            row["stages"][stage] = {"status": status, "result": _public_stage_result(result)}
            if elapsed is not None:
                row["stages"][stage]["elapsed_ms"] = elapsed
            if stage == "promotions" and isinstance(result, dict):
                row["promotion"] = core._promotion_export_row(
                    {"source_email": mask_email(pair.source.email),
                     "replacement_email": mask_email(pair.replacement.email) if pair.replacement else None,
                     "stages": {"promotions": {"status": status, "result": result}}},
                    options["country"],
                )
            if elapsed is None:
                measurement = "plan_only" if options["mode"] == "dry-run" else "not_executed"
                log_detail = {"measurement": measurement, "status": status}
            else:
                log_detail = {"elapsed_ms": elapsed, "status": status}
            if status not in {"ok", "planned", "running"}:
                log_detail.update(_failure_log_detail(result))
            if status == "exception":
                for key in ("phase", "error_code", "error_type", "mfa_factors"):
                    if result.get(key):
                        log_detail[key] = result[key]
            _log_event(run, stage=stage, status=status, source=pair.source.email,
                       replacement=pair.replacement.email if pair.replacement else None,
                       detail=log_detail,
                       proxy=promotion_proxy if stage == "promotions" else proxy)
        statuses = [str(entry.get("status")) for entry in row["stages"].values()]
        row["status"] = "planned" if options["mode"] == "dry-run" else (
            "success" if statuses and all(item == "ok" for item in statuses) else "failed"
        )
        row["message"] = "计划完成" if options["mode"] == "dry-run" else (
            "全部阶段完成" if row["status"] == "success" else "部分阶段失败"
        )
    finally:
        otp_provider.close()
        row["finished_at"] = time.time()
    return index, row


def _write_log_artifact(run: _Run) -> None:
    root = WORKSPACE_ROOT / "data" / "account_pipeline" / "web_runs"
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"run-{run.run_id}.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        for event in run.logs:
            handle.write(json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n")
    run.log_path = str(path)


def _make_export(run: _Run) -> None:
    # A dry-run is a server-side plan, not a promotion query. Do not create an
    # empty downloadable artifact that could be mistaken for real results.
    if run.mode == "dry-run" or run.export_format == "none":
        return
    # Export is a user-facing artifact too; never pass the worker's raw pair
    # identifiers to the shared writer.
    rows = []
    for row in run.results:
        if not isinstance(row, dict):
            continue
        safe_row = dict(row)
        safe_row["source_email"] = mask_email(row.get("source_email"))
        safe_row["replacement_email"] = (
            mask_email(row.get("replacement_email")) if row.get("replacement_email") else None
        )
        rows.append(safe_row)
    # ``write_export`` expects the same redacted shape that the CLI emits.
    root = WORKSPACE_ROOT / "data" / "account_pipeline" / "web_runs"
    path = root / f"run-{run.run_id}.{run.export_format}"
    run.export_count = core.write_export(rows, path, run.export_format, run.country, run.offers_only)
    if run.export_count <= 0:
        # ``write_export`` emits a valid empty file for CLI callers. The WebUI
        # download endpoint should instead report that no real offer rows are
        # available, keeping the UI and artifact state truthful.
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        run.export_bytes = None
        run.export_filename = ""
        run.export_media_type = "application/octet-stream"
        return
    run.export_bytes = path.read_bytes()
    run.export_filename = f"account-pipeline-{run.run_id}.{run.export_format}"
    run.export_media_type = {
        "json": "application/json",
        "jsonl": "application/x-ndjson",
        "csv": "text/csv; charset=utf-8",
    }.get(run.export_format, "application/octet-stream")


def _worker(run: _Run, options: dict[str, Any]) -> None:
    with run.lock:
        run.state = "running"
        run.started_at = time.time()
        run.message = "正在执行"
    pairs = _pairs(options)
    proxies = _RoundRobin(options["proxy_pool"])
    promotion_proxies = _RoundRobin(options["promotions_proxy_pool"] or options["proxy_pool"])
    with ThreadPoolExecutor(max_workers=min(run.concurrency, len(pairs)), thread_name_prefix="account-pipeline") as executor:
        futures = {
            executor.submit(_run_pair, index, pair, run, options, proxies.next(), promotion_proxies.next()): index
            for index, pair in enumerate(pairs)
        }
        for future in as_completed(futures):
            index = futures[future]
            try:
                result_index, row = future.result()
                index = result_index
            except Exception as exc:
                # A worker-construction or cleanup error must still converge
                # the run to a terminal state instead of leaving it polling
                # forever. Keep the public row redacted like normal results.
                pair = pairs[index]
                row = {
                    "source_email": mask_email(pair.source.email),
                    "replacement_email": mask_email(pair.replacement.email) if pair.replacement else None,
                    "status": "failed",
                    "message": "worker_exception",
                    "started_at": time.time(),
                    "finished_at": time.time(),
                    "stages": {},
                }
                logger.warning("pipeline worker failed: %s", type(exc).__name__)
                _log_event(
                    run,
                    stage="pipeline",
                    status="exception",
                    source=pair.source.email,
                    replacement=pair.replacement.email if pair.replacement else None,
                    detail="worker_exception",
                )
            with run.lock:
                run.results[index] = row
                run.completed += 1
                if row.get("status") == "success":
                    run.succeeded += 1
                elif row.get("status") == "planned":
                    run.planned += 1
                else:
                    run.failed += 1
                run.message = f"已完成 {run.completed}/{run.total}"
    with run.lock:
        try:
            _make_export(run)
            _write_log_artifact(run)
        except Exception as exc:
            logger.warning("pipeline artifact failed: %s", type(exc).__name__)
            run.error = type(exc).__name__
        run.finished_at = time.time()
        run.state = "done" if run.failed == 0 else "partial" if run.succeeded else "failed"
        if run.mode == "dry-run" and run.state == "done":
            run.message = "后端计划生成"
        else:
            run.message = "任务完成" if run.state == "done" else ("任务部分完成" if run.state == "partial" else "任务失败")


def _prune_runs() -> None:
    if len(_runs) <= MAX_RUNS:
        return
    finished = sorted((item for item in _runs.values() if item.finished_at), key=lambda item: item.finished_at)
    for item in finished[: max(0, len(_runs) - MAX_RUNS)]:
        _runs.pop(item.run_id, None)


def start_run(payload: dict[str, Any]) -> dict[str, Any]:
    options = validate_payload(payload)
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    run = _Run(
        run_id=run_id,
        mode=options["mode"],
        stages=options["stages"],
        country=options["country"],
        concurrency=options["concurrency"],
        export_format=options["export_format"],
        offers_only=options["offers_only"],
        access_token_export_requested=bool(options.get("access_token_export")),
        total=len(options["login"]),
        results=[None] * len(options["login"]),
        access_token_rows=[None] * len(options["login"]),
    )
    with _runs_lock:
        _prune_runs()
        _runs[run_id] = run
    thread = threading.Thread(target=_worker, args=(run, options), daemon=True, name=f"account-pipeline-{run_id[-8:]}")
    thread.start()
    return {"ok": True, "run_id": run_id, "state": "queued", "total": run.total}


def get_run(run_id: str) -> dict[str, Any] | None:
    with _runs_lock:
        run = _runs.get(str(run_id or ""))
    if run is None:
        return None
    with run.lock:
        public_results = [_public_row(row) if row is not None else {
            "status": "queued", "source_email": "<EMAIL>", "replacement_email": None, "stages": {}
        } for row in run.results]
        export = {
            "format": run.export_format,
            "count": run.export_count,
            "filename": run.export_filename or None,
            "ready": bool(run.export_bytes is not None),
            "download_url": f"/api/account-pipeline/runs/{run.run_id}/export" if run.export_bytes is not None else "",
        }
        token_count = sum(1 for item in run.access_token_rows if isinstance(item, dict) and item.get("access_token"))
        credential_count = sum(
            1 for item in run.access_token_rows
            if isinstance(item, dict)
            and item.get("new_account_email")
            and item.get("password")
            and item.get("totp_secret")
        )
        credential_export = {
            "requested": bool(run.access_token_export_requested),
            "ready": bool(run.finished_at and (token_count or credential_count)),
            "count": token_count,
            "access_token_count": token_count,
            "new_account_count": credential_count,
            "modes": ["access_token", "new_account_credentials"],
            "download_url": (
                f"/api/account-pipeline/runs/{run.run_id}/access-token-export"
                if run.finished_at and (token_count or credential_count) else ""
            ),
            "download_urls": {
                "access_token": (
                    f"/api/account-pipeline/runs/{run.run_id}/access-token-export?format=txt&mode=access_token"
                    if run.finished_at and token_count else ""
                ),
                "new_account_credentials": (
                    f"/api/account-pipeline/runs/{run.run_id}/access-token-export?format=txt&mode=new_account_credentials"
                    if run.finished_at and credential_count else ""
                ),
            },
        }
        snapshot = {
            "ok": True,
            "run_id": run.run_id,
            "state": run.state,
            "status": run.state,
            "mode": run.mode,
            "stages": list(run.stages),
            "country": run.country,
            "concurrency": run.concurrency,
            "total": run.total,
            "completed": run.completed,
            "succeeded": run.succeeded,
            "planned": run.planned,
            "failed": run.failed,
            "message": run.message,
            "created_at": run.created_at,
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "results": public_results,
            "logs": list(run.logs),
            "events": list(run.logs),
            "export": export,
            "download_ready": export["ready"],
            "download_url": export["download_url"],
            "log_file_ready": bool(run.log_path),
            "error": run.error,
            "credential_export": credential_export,
        }
        snapshot["summary"] = {"results": public_results, "export": export, "credential_export": credential_export}
        return snapshot


def get_export(run_id: str) -> tuple[bytes, str, str] | None:
    with _runs_lock:
        run = _runs.get(str(run_id or ""))
    if run is None:
        return None
    with run.lock:
        if run.export_bytes is None or not run.export_filename:
            return None
        return run.export_bytes, run.export_filename, run.export_media_type


def get_access_token_export(
    run_id: str,
    mode: str = "access_token",
) -> list[dict[str, str]] | None:
    """Return one explicit terminal-run credential export view.

    ``None`` means that the run is unknown, was not requested, or is still
    running.  Raw tokens and source credentials never enter ``get_run`` or the
    persisted log file.  ``mode=access_token`` retains the historical fields;
    ``mode=new_account_credentials`` exposes only the worker-local values
    needed to rebuild the post-change login line.
    """
    aliases = {
        "token": "access_token",
        "access-token": "access_token",
        "credential": "new_account_credentials",
        "credentials": "new_account_credentials",
        "new-account": "new_account_credentials",
        "new_account": "new_account_credentials",
        "new-account-credentials": "new_account_credentials",
    }
    mode = aliases.get(str(mode or "access_token").strip().lower(), str(mode or "access_token").strip().lower())
    if mode not in {"access_token", "new_account_credentials", "both"}:
        return None
    with _runs_lock:
        run = _runs.get(str(run_id or ""))
    if run is None:
        return None
    with run.lock:
        if not run.access_token_export_requested or not run.finished_at:
            return None
        output: list[dict[str, str]] = []
        for item in run.access_token_rows:
            if not isinstance(item, dict):
                continue
            token = str(item.get("access_token") or "").strip()
            replacement_email = str(
                item.get("new_account_email") or item.get("replacement_email") or ""
            ).strip()
            if mode == "access_token" and token:
                output.append({
                    "source_email": str(item.get("source_email") or "").strip(),
                    "replacement_email": str(item.get("replacement_email") or "").strip(),
                    "token_status": str(item.get("token_status") or "").strip(),
                    "access_token": token,
                })
            elif mode == "new_account_credentials":
                password = str(item.get("password") or "").strip()
                totp_secret = str(item.get("totp_secret") or "").strip()
                if not replacement_email or not password or not totp_secret:
                    continue
                output.append({
                    "new_account_email": replacement_email,
                    "password": password,
                    "totp_secret": totp_secret,
                    "credential": f"{replacement_email}----{password}----{totp_secret}",
                })
        return output


__all__ = [
    "LoginCredential",
    "PipelineValidationError",
    "RUN_CONFIRMATION",
    "start_run",
    "get_run",
    "get_export",
    "get_access_token_export",
    "validate_payload",
]
