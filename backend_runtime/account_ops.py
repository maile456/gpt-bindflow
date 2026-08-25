"""Focused existing-account login adapter used by the email-change pipeline.

This is the self-contained subset of ``python-register.webui.account_ops``:
protocol login, URL-based email OTP, TOTP, bounded error classification, and
proxy placeholder materialization.  Registration, billing, database, SMS and
unrelated WebUI jobs are intentionally absent.
"""
from __future__ import annotations

import logging
import re
import secrets
from typing import Any, Callable, Optional

from .auth_flow import (
    AuthFlow,
    PasswordLoginError,
    SignupInvalidStateError,
    SmsRequiredError,
    _totp_now,
)
from .config import Config
from .log_safety import redact_sensitive_text
from tools.codex_protocol_login import CodeUrlOtpProvider, MailboxRecord

from . import db


logger = logging.getLogger("standalone_email_change.account_ops")


class AccountOperationError(RuntimeError):
    """Credential-free, stable error classification for progress output."""

    def __init__(self, code: str, message: str, action: str = ""):
        super().__init__(message)
        self.code = str(code or "ACCOUNT_OPERATION_FAILED")
        self.action = str(action or "")


def _error_payload(exc: Exception) -> dict[str, str]:
    if isinstance(exc, AccountOperationError):
        code, action = exc.code, exc.action
    elif isinstance(exc, PasswordLoginError):
        code = (
            "INVALID_OPENAI_CREDENTIALS"
            if exc.code == "invalid_username_or_password"
            else "ACCOUNT_NOT_REGISTERED"
            if exc.code == "account_not_registered"
            else "ACCOUNT_DELETED_OR_DEACTIVATED"
            if exc.code == "account_deleted_or_deactivated" or exc.status == 403
            else "PASSWORD_LOGIN_FAILED"
        )
        action = "请核对账号密码。" if code == "INVALID_OPENAI_CREDENTIALS" else ""
    elif isinstance(exc, SignupInvalidStateError):
        code, action = "AUTH_INVALID_STATE", "登录事务临时失效，将重建会话重试。"
    elif isinstance(exc, SmsRequiredError):
        code, action = "SMS_VERIFICATION_FAILED", "当前登录事务要求手机验证。"
    elif any(marker in str(exc or "").lower() for marker in (
        "rate_limit_exceeded", "too many requests", "http 429",
    )):
        code, action = "OPENAI_RATE_LIMITED", "临时限流，将按退避策略重试。"
    else:
        code, action = "ACCOUNT_TASK_FAILED", ""
    payload: dict[str, str] = {
        "code": code,
        "message": redact_sensitive_text(exc, max_length=180) or exc.__class__.__name__,
        "action": action,
    }
    diagnostic = getattr(exc, "_protocol_login_diagnostic", None)
    if isinstance(diagnostic, dict):
        for key in ("phase", "error_code", "error_type", "mfa_factors"):
            value = str(diagnostic.get(key) or "").strip()[:64]
            if value:
                payload[key] = value
    return payload


class _CodeUrlMailProvider:
    """Adapt a fresh-code URL to the mail-provider contract used by AuthFlow."""

    last_persona = None

    def __init__(
        self,
        email: str,
        code_url: str,
        *,
        timeout: int,
        proxy: str = "",
        progress: Optional[Callable[..., None]] = None,
    ) -> None:
        self.email = str(email or "").strip().lower()
        self._progress = progress or (lambda *_args, **_kwargs: None)
        self._provider = CodeUrlOtpProvider(
            [MailboxRecord(self.email, str(code_url or "").strip())],
            timeout=max(10, min(int(timeout), 600)),
            interval=2.0,
        )
        session = getattr(self._provider, "_session", None)
        if session is not None:
            session.trust_env = False
            normalized_proxy = str(proxy or "").strip()
            if normalized_proxy:
                session.proxies = {"http": normalized_proxy, "https": normalized_proxy}

    def create_mailbox(self) -> str:
        return self.email

    def wait_for_otp(
        self,
        target_email: str,
        timeout: int = 240,
        issued_after: float | None = None,
    ) -> str:
        del timeout  # The provider already owns the caller-bounded timeout.
        self._progress("email_otp", "验证码已发出，正在读取邮箱", status="running")
        code = self._provider(target_email or self.email, after_ts=issued_after)
        self._progress("email_otp", "邮箱验证码读取成功", status="success")
        return code

    def close(self) -> None:
        self._provider.close()


def _login_imported_account(
    item: dict[str, Any],
    *,
    proxy: str = "",
    otp_timeout: int = 180,
    progress: Optional[Callable[..., None]] = None,
    persist_credentials: bool = False,
) -> dict[str, Any]:
    """Log in one submitted existing account without persisting its secrets."""
    del persist_credentials  # Standalone mode is always memory-only.
    emit = progress or (lambda *_args, **_kwargs: None)
    email = str(item.get("email") or "").strip().lower()
    password = str(item.get("password") or "").strip()
    secret = db.normalize_totp_secret(str(item.get("totp_secret") or ""))
    code_url = str(item.get("otp_url") or "").strip()
    if not email or not password or not secret or not code_url:
        raise AccountOperationError("LOGIN_INPUT_INCOMPLETE", "登录资料不完整")

    emit("prepare", "正在准备已有账号登录", status="running")
    mail = _CodeUrlMailProvider(
        email,
        code_url,
        timeout=otp_timeout,
        proxy=proxy,
        progress=emit,
    )

    def totp_provider() -> str:
        emit("totp", "正在生成并提交 2FA 验证码", status="running")
        return _totp_now(secret)

    def email_mfa_provider(issued_after: float = 0.0) -> str:
        emit("mfa", "MFA 邮箱验证码已发出，正在读取", status="running")
        code = mail.wait_for_otp(email, issued_after=issued_after)
        emit("mfa", "MFA 邮箱验证码读取成功", status="success")
        return code

    flow = AuthFlow(Config(proxy=str(proxy or "").strip() or None))
    try:
        emit("login", "正在登录已有账号", status="running")
        try:
            result = flow.run_protocol_login(
                mail,
                email,
                password=password,
                allow_registration_fallback=False,
                totp_code_provider=totp_provider,
                email_mfa_code_provider=email_mfa_provider,
                codex_rt_optional=True,
                prefer_email_otp=False,
            )
        except Exception as exc:
            diagnostic_fn = getattr(flow, "protocol_login_diagnostic", None)
            if callable(diagnostic_fn):
                try:
                    diagnostic = diagnostic_fn(exc)
                    if isinstance(diagnostic, dict):
                        setattr(exc, "_protocol_login_diagnostic", {
                            key: str(value)[:64]
                            for key, value in diagnostic.items()
                            if key in {"phase", "error_code", "error_type", "mfa_factors"}
                        })
                except Exception:
                    pass
            raise

        data = result.to_dict()
        data["email"] = email
        client_session_id = str(getattr(flow, "_client_auth_session_id", "") or "").strip()
        if client_session_id:
            data["session_id"] = client_session_id
        data.pop("password", None)
        data.pop("totp_secret", None)
        emit("persist", "登录会话已生成（输入凭据未保存）", status="success")
        return data
    except Exception as exc:
        try:
            diagnostic = flow.protocol_login_diagnostic(exc)
            setattr(exc, "_protocol_login_diagnostic", diagnostic)
        except Exception:
            pass
        raise
    finally:
        try:
            flow.session.close()
        except Exception:
            pass
        mail.close()


def _pick_account_proxy(proxy: str = "") -> str:
    """Materialize the source WebUI's optional ``{sid}`` placeholder locally."""
    value = str(proxy or "").strip()
    if "{sid}" in value:
        value = value.replace("{sid}", secrets.token_hex(8))
    return value
