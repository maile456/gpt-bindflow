"""Pure-protocol ChatGPT web login (email + password + TOTP 2FA).

No browser process is involved: every step is a plain HTTP call performed with
curl_cffi (Chrome TLS/JA3 impersonation) plus a Python-side Sentinel
proof-of-work. The chain mirrors what the real web client does:

1. `GET  chatgpt.com/api/auth/providers`      – warm the NextAuth session
2. `GET  chatgpt.com/api/auth/csrf`           – CSRF token
3. `POST chatgpt.com/api/auth/signin/openai`  – obtain the authorize URL
4. `GET  auth.openai.com/api/accounts/authorize?...` – establish auth cookies
5. `POST sentinel.openai.com/backend-api/sentinel/req` – per-flow challenge
6. `POST auth.openai.com/api/accounts/authorize/continue` – submit the email
7. `POST auth.openai.com/api/accounts/password/verify`   – submit the password
8. `POST auth.openai.com/api/accounts/mfa/verify`        – submit the TOTP code
9. follow redirects to `chatgpt.com/api/auth/callback/openai?code=...`
10. `GET chatgpt.com/api/auth/session`        – read accessToken + session cookie
"""
from __future__ import annotations

import base64
import json
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from curl_cffi import requests as cffi_requests

from .fingerprint import IMPERSONATE, build_profile, validate_profile
from .sentinel import (
    DEFAULT_SENTINEL_SV,
    FLOW_AUTHORIZE_CONTINUE,
    FLOW_MFA_VERIFY,
    FLOW_PASSWORD_VERIFY,
    SENTINEL_REQ_URL,
    build_requirements_body,
    build_sentinel_headers,
    challenge_requirements,
    digest,
    requirements_token,
    turnstile_wall,
)
from .totp import current_totp

CHATGPT_ORIGIN = "https://chatgpt.com"
AUTH_ORIGIN = "https://auth.openai.com"
SENTINEL_ORIGIN = "https://sentinel.openai.com"

PROVIDERS_URL = f"{CHATGPT_ORIGIN}/api/auth/providers"
CSRF_URL = f"{CHATGPT_ORIGIN}/api/auth/csrf"
SIGNIN_URL = f"{CHATGPT_ORIGIN}/api/auth/signin/openai"
SESSION_URL = f"{CHATGPT_ORIGIN}/api/auth/session"
CALLBACK_PATH = "/api/auth/callback/openai"

AUTHORIZE_CONTINUE_URL = f"{AUTH_ORIGIN}/api/accounts/authorize/continue"
PASSWORD_VERIFY_URL = f"{AUTH_ORIGIN}/api/accounts/password/verify"
MFA_ISSUE_CHALLENGE_URL = f"{AUTH_ORIGIN}/api/accounts/mfa/issue_challenge"
MFA_VERIFY_URL = f"{AUTH_ORIGIN}/api/accounts/mfa/verify"
WORKSPACE_SELECT_URL = f"{AUTH_ORIGIN}/api/accounts/workspace/select"

SESSION_COOKIE_NAME = "__Secure-next-auth.session-token"
AUTH_SESSION_COOKIE_NAME = "oai-client-auth-session"

LOGIN_PAGE_URL = f"{AUTH_ORIGIN}/log-in"
PASSWORD_PAGE_URL = f"{AUTH_ORIGIN}/log-in/password"
MFA_PAGE_URL = f"{AUTH_ORIGIN}/mfa"

_PASSKEY_CLIENT_CAPABILITIES = "11111"
_MAX_REDIRECTS = 12
_CLOUDFLARE_MARKERS = ("just a moment", "cf-chl", "verify you are human", "attention required")

# Flows that must never be requested with a Turnstile wall.
_RETRYABLE_STATUS = {403, 408, 425, 429, 500, 502, 503, 504}


class ProtocolError(RuntimeError):
    """Structured protocol failure with a retryable classification."""

    def __init__(self, message: str, *, code: str = "protocol_failed", retryable: bool = False, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.retryable = bool(retryable)
        self.status = status


@dataclass
class ProtocolLoginResult:
    session: dict[str, Any]
    session_token: str
    driver: str = "protocol"
    steps: list[str] = field(default_factory=list)


def protocol_ready() -> tuple[bool, str]:
    """Report whether the protocol stack can run (curl_cffi importable)."""
    try:
        import curl_cffi  # noqa: F401
    except Exception as exc:  # pragma: no cover - environment dependent
        return False, f"curl_cffi 不可用: {type(exc).__name__}: {exc}"
    return True, ""


def _is_cloudflare_page(text: str) -> bool:
    low = str(text or "")[:4000].lower()
    return any(marker in low for marker in _CLOUDFLARE_MARKERS)


def _decode_jwt_segment(segment: str) -> dict[str, Any]:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _normalize_page_type(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace("/", "_").replace(" ", "_")


def flow_page_type(payload: dict[str, Any] | None) -> str:
    """Extract the current auth page from an authorize/continue-style response."""
    if not isinstance(payload, dict):
        return ""
    containers: list[dict[str, Any]] = [payload]
    nested = payload.get("data")
    if isinstance(nested, dict):
        containers.append(nested)

    urls: list[str] = []
    for container in containers:
        page = container.get("page")
        if isinstance(page, dict):
            page_type = _normalize_page_type(page.get("type"))
            if page_type:
                return page_type
            page_payload = page.get("payload")
            if isinstance(page_payload, dict):
                urls.append(str(page_payload.get("url") or ""))
            page_url = page.get("url")
            if isinstance(page_url, str):
                urls.append(page_url)

        page_type = _normalize_page_type(container.get("page_type"))
        if page_type:
            return page_type
        for key in ("continue_url", "redirect_url", "url", "next", "location"):
            value = container.get(key)
            if isinstance(value, str):
                urls.append(value)

    target = " ".join(u.lower() for u in urls if u)
    if "log-in/password" in target or "login/password" in target:
        return "login_password"
    if "email-verification" in target or "email-otp" in target:
        return "email_otp_verification"
    if "mfa" in target or "2fa" in target:
        return "mfa_challenge"
    if "workspace" in target:
        return "workspace_select"
    if CALLBACK_PATH in target:
        return "callback"
    return ""


def next_hop_url(*payloads: dict[str, Any] | None) -> str:
    """Pick the server-provided next URL from one or more responses."""
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        for container in (payload, payload.get("data")):
            if not isinstance(container, dict):
                continue
            for key in ("continue_url", "redirect_url", "url", "next", "location"):
                value = container.get(key)
                if isinstance(value, str) and value.startswith(("http://", "https://", "/")):
                    return value
            page = container.get("page")
            if isinstance(page, dict):
                page_payload = page.get("payload")
                if isinstance(page_payload, dict):
                    url = page_payload.get("url")
                    if isinstance(url, str) and url.startswith(("http://", "https://", "/")):
                        return url
    return ""


def _totp_factor_ids(page_payload: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for item in page_payload.get("factors") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("factor_type") or item.get("type") or "").lower() != "totp":
            continue
        factor_id = str(item.get("id") or item.get("factor_id") or "").strip()
        if factor_id and factor_id not in ids:
            ids.append(factor_id)
    return ids


def extract_totp_factor_id(*payloads: dict[str, Any] | None) -> str:
    """Find the server-designated TOTP factor id in password/session payloads."""
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        page = payload.get("page")
        if not isinstance(page, dict):
            continue
        page_payload = page.get("payload")
        if not isinstance(page_payload, dict):
            continue
        designated = str(page_payload.get("factor_id") or "").strip()
        if designated:
            return designated
        listed = _totp_factor_ids(page_payload)
        if listed:
            return listed[0]

    for payload in payloads:
        if not isinstance(payload, (dict, list)):
            continue
        pending: list[Any] = [payload]
        index = 0
        while index < len(pending):
            value = pending[index]
            index += 1
            if isinstance(value, dict):
                factor_type = str(value.get("factor_type") or value.get("type") or "").lower()
                if factor_type == "totp":
                    factor_id = str(value.get("factor_id") or value.get("id") or "").strip()
                    if factor_id:
                        return factor_id
                pending.extend(item for item in value.values() if isinstance(item, (dict, list)))
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, (dict, list)))
    return ""


def collect_session_token(cookies: Any) -> str:
    """Join NextAuth's chunked `__Secure-next-auth.session-token[.N]` cookies."""
    direct = ""
    chunks: dict[int, str] = {}
    try:
        jar = list(cookies.jar)
    except Exception:
        jar = []
    for cookie in jar:
        name = str(getattr(cookie, "name", "") or "")
        value = str(getattr(cookie, "value", "") or "")
        if not name or not value:
            continue
        if name == SESSION_COOKIE_NAME:
            direct = value
        elif name.startswith(SESSION_COOKIE_NAME + "."):
            suffix = name[len(SESSION_COOKIE_NAME) + 1 :]
            if suffix.isdigit():
                chunks[int(suffix)] = value
    if chunks:
        return "".join(chunks[i] for i in sorted(chunks))
    return direct


class ProtocolSession:
    """One curl_cffi session with a coherent device id + browser profile."""

    def __init__(
        self,
        *,
        proxy: str = "",
        timeout: float = 30,
        locale: str = "",
        user_agent: str = "",
        sentinel_sv: str = DEFAULT_SENTINEL_SV,
        log: Callable[[str], None] | None = None,
        cancel_event: Any = None,
        http_session: Any = None,
    ):
        self.proxy = str(proxy or "").strip()
        self.timeout = float(timeout or 30)
        self.sentinel_sv = str(sentinel_sv or DEFAULT_SENTINEL_SV)
        self.log = log or (lambda _m: None)
        self.cancel_event = cancel_event

        self.device_id = str(uuid.uuid4())
        self.auth_session_logging_id = str(uuid.uuid4())
        self.oai_session_id = str(uuid.uuid4())
        self.sentinel_sid = str(uuid.uuid4())
        self.datadog_trace_id = str(random.getrandbits(63))
        self.datadog_parent_id = str(random.getrandbits(63))

        self.profile = build_profile(locale=locale, user_agent=user_agent, build_version=self.sentinel_sv)
        self.profile_issues = validate_profile(self.profile)

        if http_session is not None:
            self.session = http_session
        else:
            self.session = cffi_requests.Session(impersonate=IMPERSONATE)
            self.session.timeout = self.timeout
            if self.proxy:
                self.session.proxies = {"http": self.proxy, "https": self.proxy}

        for domain in ("chatgpt.com", "auth.openai.com", "sentinel.openai.com"):
            try:
                self.session.cookies.set("oai-did", self.device_id, domain=domain, path="/")
            except Exception:
                pass

    # ---------------- headers ----------------

    def _common_headers(self) -> dict[str, str]:
        profile = self.profile
        return {
            "user-agent": str(profile.get("user_agent") or ""),
            "accept-language": str(profile.get("accept_language") or "en-US,en;q=0.9"),
            "sec-ch-ua": str(profile.get("sec_ch_ua") or ""),
            "sec-ch-ua-mobile": str(profile.get("sec_ch_ua_mobile") or "?0"),
            "sec-ch-ua-platform": str(profile.get("sec_ch_ua_platform") or '"macOS"'),
        }

    def _rum_headers(self) -> dict[str, str]:
        trace_hex = format(int(self.datadog_trace_id), "032x")[-32:]
        parent_hex = format(int(self.datadog_parent_id), "016x")[-16:]
        return {
            "traceparent": f"00-{trace_hex}-{parent_hex}-01",
            "tracestate": "dd=s:1;o:rum",
            "x-datadog-origin": "rum",
            "x-datadog-sampling-priority": "1",
            "x-datadog-trace-id": self.datadog_trace_id,
            "x-datadog-parent-id": self.datadog_parent_id,
            "x-access-flow-invocation-id": str(uuid.uuid4()),
        }

    def nextauth_headers(self, referer: str = f"{CHATGPT_ORIGIN}/") -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": "*/*",
            "content-type": "application/json",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "referer": referer,
            "priority": "u=1, i",
        })
        return headers

    def auth_headers(self, referer: str = LOGIN_PAGE_URL) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": "application/json",
            "content-type": "application/json",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "referer": referer,
            "origin": AUTH_ORIGIN,
            "priority": "u=1, i",
        })
        headers.update(self._rum_headers())
        return headers

    def navigate_headers(self, *, referer: str, same_origin: bool) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
                "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
            ),
            "sec-fetch-site": "same-origin" if same_origin else "cross-site",
            "sec-fetch-mode": "navigate",
            "sec-fetch-dest": "document",
            "sec-fetch-user": "?1",
            "referer": referer,
            "priority": "u=0, i",
            "upgrade-insecure-requests": "1",
        })
        return headers

    def sentinel_headers(self) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": "*/*",
            "content-type": "text/plain;charset=UTF-8",
            "origin": SENTINEL_ORIGIN,
            "referer": f"{SENTINEL_ORIGIN}/backend-api/sentinel/frame.html?sv={self.sentinel_sv}",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "priority": "u=1, i",
        })
        return headers

    # ---------------- transport ----------------

    def cancelled(self) -> bool:
        return bool(self.cancel_event is not None and self.cancel_event.is_set())

    def _check_cancel(self) -> None:
        if self.cancelled():
            raise ProtocolError("任务已手动取消", code="cancelled", retryable=False)

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        """Perform one HTTP request and classify transport/HTTP failures."""
        self._check_cancel()
        kwargs.setdefault("timeout", self.timeout)
        try:
            return self.session.request(method.upper(), url, headers=headers, **kwargs)
        except Exception as exc:
            text = f"{type(exc).__name__}: {exc}"
            low = text.lower()
            retryable = any(
                key in low
                for key in ("timeout", "timed out", "proxy", "connection", "ssl", "tls", "reset", "refused", "curl: (")
            )
            raise ProtocolError(f"网络/代理请求失败: {text}", code="proxy_error", retryable=retryable) from exc

    def get(self, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        return self.request("GET", url, headers=headers, **kwargs)

    def post(self, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        return self.request("POST", url, headers=headers, **kwargs)

    def _raise_for_status(self, resp: Any, *, step: str, extra_retry: bool = False) -> None:
        status = int(getattr(resp, "status_code", 0) or 0)
        if status in (200, 201, 204):
            return
        body = ""
        try:
            body = str(getattr(resp, "text", "") or "")
        except Exception:
            body = ""
        if _is_cloudflare_page(body):
            raise ProtocolError(
                f"{step} 被 Cloudflare 安全校验拦截 (HTTP {status})",
                code="challenge_blocked",
                retryable=True,
            )
        error_code = _extract_error_code(body)
        retryable = status in _RETRYABLE_STATUS or extra_retry
        detail = f"{step} 失败 HTTP {status}"
        if error_code:
            detail += f" error={error_code}"
        snippet = " ".join(body.split())[:240]
        if error_code == "invalid_state":
            # The auth session lost its server-side state (dropped cookies, or the
            # authorize navigation never reached the login page). A fresh session
            # on another exit IP usually recovers.
            raise ProtocolError(
                f"{detail}: {snippet}" if snippet else detail,
                code="invalid_state",
                retryable=True,
            )
        if error_code in {"invalid_credentials", "wrong_password", "incorrect_password", "invalid_password"}:
            raise ProtocolError(
                f"{detail}: {snippet}" if snippet else detail,
                code="password_incorrect",
                retryable=False,
            )
        if error_code in {"rate_limit_exceeded", "too_many_requests"}:
            raise ProtocolError(
                f"{detail}: {snippet}" if snippet else detail,
                code="rate_limited",
                retryable=True,
            )
        raise ProtocolError(
            f"{detail}: {snippet}" if snippet else detail,
            code=f"http_{status}",
            retryable=retryable,
        )

    # ---------------- sentinel ----------------

    def sentinel_challenge(self, flow: str) -> dict[str, Any]:
        """POST sentinel/req and return the challenge JSON."""
        p = requirements_token(self.profile, device_id=self.device_id, sentinel_sid=self.sentinel_sid)
        body = build_requirements_body(p=p, device_id=self.device_id, flow=flow)
        resp = self.post(SENTINEL_REQ_URL, headers=self.sentinel_headers(), data=body)
        self._raise_for_status(resp, step=f"sentinel/{flow}", extra_retry=True)
        try:
            data = resp.json()
        except Exception as exc:
            raise ProtocolError(f"sentinel/{flow} 响应不是 JSON", code="invalid_json", retryable=True) from exc
        if not isinstance(data, dict):
            raise ProtocolError(f"sentinel/{flow} 响应结构异常", code="invalid_json", retryable=True)
        requires = challenge_requirements(data)
        self.log(
            f"sentinel({flow}) 已获取挑战 persona={data.get('persona') or '?'} 要求={','.join(requires) or '无'}"
        )
        if turnstile_wall(data):
            raise ProtocolError(
                f"sentinel({flow}) 要求交互式 Turnstile 校验，协议通道无法完成",
                code="turnstile_required",
                retryable=False,
            )
        return data

    def sentinel_header(self, flow: str, max_pow_attempts: int = 500_000) -> tuple[str, str]:
        challenge = self.sentinel_challenge(flow)
        header, so_header = build_sentinel_headers(
            challenge,
            flow=flow,
            device_id=self.device_id,
            profile=self.profile,
            sentinel_sid=self.sentinel_sid,
            max_pow_attempts=max_pow_attempts,
            cancel_check=self.cancelled,
        )
        self.log(f"sentinel({flow}) token 已生成 p={digest(header)}")
        return header, so_header

    def post_auth_json(
        self,
        url: str,
        payload: dict[str, Any] | str,
        *,
        referer: str,
        flow: str | None = None,
        sentinel: tuple[str, str] | None = None,
        step: str = "",
    ) -> Any:
        """POST an auth.openai.com JSON endpoint with optional sentinel headers."""
        headers = self.auth_headers(referer=referer)
        if flow and sentinel is None:
            sentinel = self.sentinel_header(flow)
        if sentinel:
            header, so_header = sentinel
            headers["openai-sentinel-token"] = header
            if so_header:
                headers["openai-sentinel-so-token"] = so_header
        body = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"))
        resp = self.post(url, headers=headers, data=body, allow_redirects=False)
        self._raise_for_status(resp, step=step or url)
        return resp

    # ---------------- cookies ----------------

    def auth_session_cookie_payload(self) -> dict[str, Any]:
        """Decode the `oai-client-auth-session` cookie payload (factored id list)."""
        raw = ""
        try:
            for cookie in self.session.cookies.jar:
                if str(getattr(cookie, "name", "") or "") == AUTH_SESSION_COOKIE_NAME:
                    raw = str(getattr(cookie, "value", "") or "")
                    break
        except Exception:
            raw = ""
        if not raw:
            return {}
        return _decode_jwt_segment(raw.split(".")[0])

    def session_token(self) -> str:
        return collect_session_token(self.session.cookies)


def _extract_error_code(body: str) -> str:
    try:
        payload = json.loads(body or "")
    except Exception:
        return ""
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("code") or "")
    return str(payload.get("code") or payload.get("error_code") or "")


def _json_of(resp: Any) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _resolve(url: str, base: str = AUTH_ORIGIN) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if text.startswith("/"):
        return base + text
    return text


def _with_authorize_context(authorize_url: str, *, device_id: str, logging_id: str, email: str) -> str:
    """Keep the front-end's login context params even if NextAuth trims them."""
    try:
        parsed = urlparse(authorize_url)
    except Exception:
        return authorize_url
    if not parsed.netloc.endswith("auth.openai.com"):
        return authorize_url
    params = parse_qs(parsed.query, keep_blank_values=True)
    required = {
        "ext-oai-did": device_id,
        "auth_session_logging_id": logging_id,
        "ext-passkey-client-capabilities": _PASSKEY_CLIENT_CAPABILITIES,
        "screen_hint": "login_or_signup",
        "login_hint": email,
    }
    changed = False
    for key, value in required.items():
        if not params.get(key):
            params[key] = [value]
            changed = True
    if not changed:
        return authorize_url
    query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=query))


def follow_to_callback(ps: ProtocolSession, url: str, *, log: Callable[[str], None] | None = None) -> str:
    """Hop through redirects until the NextAuth callback URL is reached."""
    emit = log or ps.log
    current = _resolve(url, AUTH_ORIGIN)
    for hop in range(_MAX_REDIRECTS):
        ps._check_cancel()
        if CALLBACK_PATH in current and current.startswith(CHATGPT_ORIGIN):
            return current
        host = urlparse(current).netloc.lower()
        headers = ps.navigate_headers(referer=f"{CHATGPT_ORIGIN}/", same_origin=host.endswith("auth.openai.com"))
        resp = ps.get(current, headers=headers, allow_redirects=False)
        status = int(getattr(resp, "status_code", 0) or 0)
        location = ""
        try:
            location = str(resp.headers.get("location") or resp.headers.get("Location") or "")
        except Exception:
            location = ""
        emit(f"回调跟随 hop={hop} status={status} 落点={urlparse(current).path}")
        if location:
            nxt = _resolve(location, AUTH_ORIGIN)
            if CALLBACK_PATH in nxt:
                return nxt
            current = nxt
            continue
        if status in (200, 201, 204):
            # A 200 without redirect means the flow stopped at an HTML page.
            page_type = flow_page_type({"url": current})
            raise ProtocolError(
                f"回调跟随中断：{page_type or urlparse(current).path} 未继续跳转",
                code="callback_interrupted",
                retryable=False,
            )
        ps._raise_for_status(resp, step="回调跟随", extra_retry=status in _RETRYABLE_STATUS)
        raise ProtocolError(
            f"回调跟随中断 status={status}", code="callback_interrupted", retryable=False
        )
    raise ProtocolError(f"回调跟随超过 {_MAX_REDIRECTS} 跳", code="callback_interrupted", retryable=False)


def _login_methods(payload: dict[str, Any] | None) -> dict[str, bool]:
    """Read the `login_methods` list offered for the current auth page."""
    out: dict[str, bool] = {}
    page = (payload or {}).get("page")
    if isinstance(page, dict):
        page_payload = page.get("payload")
        if isinstance(page_payload, dict):
            for item in page_payload.get("login_methods") or []:
                if isinstance(item, dict):
                    kind = str(item.get("type") or "").strip().lower()
                    if kind:
                        out[kind] = True
    return out


def _preflight_web_login(ps: ProtocolSession, emit: Callable[[str], None]) -> None:
    """Warm chatgpt.com only; abort early if Cloudflare challenges `/auth/login` itself."""
    try:
        resp = ps.get(
            f"{CHATGPT_ORIGIN}/auth/login",
            headers=ps.navigate_headers(referer=f"{CHATGPT_ORIGIN}/", same_origin=True),
            allow_redirects=True,
        )
        status = int(getattr(resp, "status_code", 0) or 0)
        emit(f"预热 /auth/login status={status}")
        if status == 403:
            cf_mit = str(resp.headers.get("cf-mitigated") or "").lower()
            body_low = str(getattr(resp, "text", "") or "")[:400].lower()
            if cf_mit == "challenge" or "just a moment" in body_low or "cf-chl" in body_low:
                raise ProtocolError(
                    "预热 /auth/login 被 Cloudflare 安全校验拦截 (HTTP 403)，提前切换代理",
                    code="challenge_blocked",
                    status=403,
                    retryable=True,
                )
    except ProtocolError as exc:
        if exc.code == "challenge_blocked":
            raise
        emit(f"预热 /auth/login 跳过: {exc.code}")


def _follow_authorize(
    ps: ProtocolSession,
    authorize_url: str,
    emit: Callable[[str], None],
    *,
    attempts: int = 2,
) -> tuple[str, Any]:
    """Trigger the authorize redirect and stop at the 302.

    The 302 carries the auth-session cookies (and names the page the browser
    would render). Following it into `/email-verification` or `/log-in` only
    produces a Cloudflare challenge, so the redirect body is never fetched.
    """
    resp = None
    location = ""
    for attempt in range(1, attempts + 1):
        resp = ps.get(
            authorize_url,
            headers=ps.navigate_headers(referer=f"{CHATGPT_ORIGIN}/", same_origin=False),
            allow_redirects=False,
        )
        status = int(getattr(resp, "status_code", 0) or 0)
        location = str(resp.headers.get("location") or resp.headers.get("Location") or "")
        if status in (301, 302, 303, 307, 308) and location:
            emit(f"授权重定向 status={status} → {urlparse(_resolve(location, AUTH_ORIGIN)).path or '/'}")
            return _resolve(location, AUTH_ORIGIN), resp
        if status in (200, 201, 204):
            # Some flows render the authorize page directly and let the SPA call
            # the API; nothing more to navigate.
            emit(f"授权端点直接返回 {status}，跳过页面导航")
            return str(getattr(resp, "url", "") or authorize_url), resp
        if attempt < attempts and status in _RETRYABLE_STATUS:
            emit(f"授权导航 {status}，{attempt}/{attempts} 次重试")
            time.sleep(0.9 * attempt)
            continue
        ps._raise_for_status(resp, step="跟随 authorize", extra_retry=True)
        break
    return authorize_url, resp


def _ensure_password_page(ps: ProtocolSession, emit: Callable[[str], None]) -> None:
    """No-op marker.

    `/log-in/password` is an HTML page behind the Cloudflare challenge; opening
    it over plain HTTP returns 403 and adds nothing, because `password/verify`
    is an XHR endpoint that validates against the auth-session cookie.
    """
    emit("跳转密码页（HTML 页面由 Cloudflare 挑战保护，协议模式直接调 API）")


def _select_workspace_if_needed(ps: ProtocolSession, payload: dict[str, Any], *, log: Callable[[str], None]) -> dict[str, Any]:
    """Team accounts stop on workspace_select; pick the first available workspace."""
    page_type = flow_page_type(payload)
    if page_type != "workspace_select" and "workspace/select" not in next_hop_url(payload):
        return payload
    cookie_payload = ps.auth_session_cookie_payload()
    workspaces = cookie_payload.get("workspaces") if isinstance(cookie_payload, dict) else None
    workspace_id = ""
    if isinstance(workspaces, list) and workspaces:
        active = [
            w
            for w in workspaces
            if isinstance(w, dict) and w.get("id") and not w.get("is_deactivated") and not w.get("disabled")
        ]
        pool_ws = active or [w for w in workspaces if isinstance(w, dict) and w.get("id")]
        personal = next(
            (
                w
                for w in pool_ws
                if str(w.get("structure") or w.get("kind") or "").lower() == "personal"
            ),
            None,
        )
        picked = personal or (pool_ws[0] if pool_ws else None)
        if picked:
            workspace_id = str(picked.get("id") or "")
    if not workspace_id:
        raise ProtocolError("需要选择 workspace，但 oai-client-auth-session 里没有 workspace id", code="workspace_missing")
    log(f"选择 workspace={workspace_id[:8]}…")
    resp = ps.post_auth_json(
        WORKSPACE_SELECT_URL,
        {"workspace_id": workspace_id},
        referer=f"{AUTH_ORIGIN}/sign-in-with-chatgpt/consent",
        step="workspace/select",
    )
    merged = dict(payload)
    merged.update(_json_of(resp) or {})
    location = ""
    try:
        location = str(resp.headers.get("location") or "")
    except Exception:
        location = ""
    if location:
        merged["continue_url"] = _resolve(location, AUTH_ORIGIN)
    return merged


def _safe_totp_code(totp_secret: str, *, min_remaining: int = 4, cancel_event: Any = None) -> str:
    """Wait past the 30s TOTP boundary if only <4s remain so OpenAI doesn't reject as expired."""
    rem = 30 - (int(time.time()) % 30)
    if rem < min_remaining:
        wait_sec = min(6.0, rem + 1.5)
        if cancel_event is not None and hasattr(cancel_event, "wait"):
            cancel_event.wait(wait_sec)
        else:
            time.sleep(wait_sec)
    elif rem >= 29:
        if cancel_event is not None and hasattr(cancel_event, "wait"):
            cancel_event.wait(1.5)
        else:
            time.sleep(1.5)
    return str(current_totp(totp_secret) or "").strip()


def fetch_session(ps: ProtocolSession, *, log: Callable[[str], None] | None = None) -> ProtocolLoginResult:
    """Read `/api/auth/session` with the cookies collected so far."""
    emit = log or ps.log
    token = ps.session_token()
    if not token:
        raise ProtocolError("登录完成后仍未拿到 session-token Cookie", code="cookie_missing", retryable=False)
    headers = ps.nextauth_headers(referer=f"{CHATGPT_ORIGIN}/")
    headers["accept"] = "application/json"
    resp = ps.get(SESSION_URL, headers=headers)
    ps._raise_for_status(resp, step="读取 /api/auth/session", extra_retry=True)
    data = _json_of(resp)
    if not data.get("accessToken"):
        raise ProtocolError("session 接口未返回 accessToken（Cookie 可能未被接受）", code="session_missing", retryable=False)
    new_token = ps.session_token() or token
    emit(f"已获取 accessToken（长度 {len(str(data.get('accessToken') or ''))}）")
    return ProtocolLoginResult(session=data, session_token=new_token)


def login_with_password(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    max_pow_attempts: int = 500_000,
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    cancel_event: Any = None,
    session: ProtocolSession | None = None,
) -> ProtocolLoginResult:
    """Run the full protocol login chain and return the web session payload."""
    emit = log or (lambda _m: None)

    def stage(name: str) -> None:
        if stage_cb:
            stage_cb(name)
        emit(name)

    ps = session or ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        sentinel_sv=sentinel_sv,
        log=emit,
        cancel_event=cancel_event,
    )
    if session is not None:
        ps.log = emit
        ps.cancel_event = cancel_event

    for issue in getattr(ps, "profile_issues", []) or []:
        emit(f"画像提示: {issue}")
    emit(f"协议会话 device_id={ps.device_id[:8]}… proxy={proxy or 'direct'}")

    # 1. NextAuth warm-up
    stage("连接 NextAuth")
    resp = ps.get(PROVIDERS_URL, headers=ps.nextauth_headers())
    ps._raise_for_status(resp, step="获取 providers", extra_retry=True)

    # 2. CSRF token
    stage("获取 CSRF")
    resp = ps.get(CSRF_URL, headers=ps.nextauth_headers())
    ps._raise_for_status(resp, step="获取 CSRF", extra_retry=True)
    csrf = str(_json_of(resp).get("csrfToken") or "")
    if not csrf:
        raise ProtocolError("CSRF 响应缺少 csrfToken", code="csrf_missing", retryable=True)

    # 3. Authorize URL
    stage("请求授权地址")
    _preflight_web_login(ps, emit)
    query = urlencode({
        "prompt": "login",
        "ext-oai-did": ps.device_id,
        "auth_session_logging_id": ps.auth_session_logging_id,
        "ext-passkey-client-capabilities": _PASSKEY_CLIENT_CAPABILITIES,
        "screen_hint": "login_or_signup",
        "login_hint": email,
    })
    headers = ps.nextauth_headers(referer=f"{CHATGPT_ORIGIN}/")
    headers["content-type"] = "application/x-www-form-urlencoded"
    headers["origin"] = CHATGPT_ORIGIN
    resp = ps.post(
        f"{SIGNIN_URL}?{query}",
        headers=headers,
        data=urlencode({"callbackUrl": f"{CHATGPT_ORIGIN}/", "csrfToken": csrf, "json": "true"}),
        allow_redirects=False,
    )
    ps._raise_for_status(resp, step="发起 signin/openai", extra_retry=True)
    authorize_url = str(_json_of(resp).get("url") or "")
    if not authorize_url:
        raise ProtocolError("signin/openai 未返回 authorize URL", code="authorize_missing", retryable=True)
    authorize_url = _with_authorize_context(
        authorize_url,
        device_id=ps.device_id,
        logging_id=ps.auth_session_logging_id,
        email=email,
    )
    emit(f"authorize 已就绪 host={urlparse(authorize_url).netloc}")

    # 4. Establish auth.openai.com cookies by following the authorize redirect chain
    stage("建立授权会话")
    landing, resp = _follow_authorize(ps, authorize_url, emit)
    emit(f"授权落点 {urlparse(landing).path or '/'}")

    # 5. Submit the email
    stage("提交邮箱")
    resp = ps.post_auth_json(
        AUTHORIZE_CONTINUE_URL,
        {"username": {"kind": "email", "value": email}},
        referer=LOGIN_PAGE_URL,
        flow=FLOW_AUTHORIZE_CONTINUE,
        step="authorize/continue",
    )
    email_payload = _json_of(resp)
    page_type = flow_page_type(email_payload) or flow_page_type({"url": landing})
    emit(f"邮箱已提交，下一步={page_type or 'unknown'}")
    if page_type in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证，协议通道无法完成", code="phone_required", retryable=False)
    if page_type == "email_otp_verification" and not _login_methods(email_payload).get("password"):
        raise ProtocolError(
            "该账号只提供邮箱验证码登录，未开放密码通道",
            code="password_flow_unavailable",
            retryable=False,
        )
    if page_type == "email_otp_verification":
        emit("服务端同时提供密码通道，切换到密码页继续")

    # 6. Submit the password
    stage("提交密码")
    if not str(password or "").strip():
        raise ProtocolError("登录密码为空", code="password_missing", retryable=False)
    _ensure_password_page(ps, emit)
    resp = ps.post_auth_json(
        PASSWORD_VERIFY_URL,
        {"password": password},
        referer=PASSWORD_PAGE_URL,
        flow=FLOW_PASSWORD_VERIFY,
        step="password/verify",
    )
    password_payload = _json_of(resp)
    password_page = flow_page_type(password_payload)
    emit(f"密码已通过，下一步={password_page or 'unknown'}")
    if password_page in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证，协议通道无法完成", code="phone_required", retryable=False)

    # 7. TOTP 2FA
    factor_id = extract_totp_factor_id(password_payload, ps.auth_session_cookie_payload())
    verified_payload: dict[str, Any] = password_payload
    if factor_id:
        stage("提交 2FA")
        code = _safe_totp_code(totp_secret, min_remaining=4, cancel_event=cancel_event)
        if len(code) != 6 or not code.isdigit():
            raise ProtocolError("TOTP 验证码生成异常", code="totp_invalid", retryable=False)
        try:
            ps.post_auth_json(
                MFA_ISSUE_CHALLENGE_URL,
                {"id": factor_id, "type": "totp", "force_fresh_challenge": False},
                referer=f"{AUTH_ORIGIN}/",
                flow=None,  # issue_challenge never carries sentinel headers
                step="mfa/issue_challenge",
            )
        except ProtocolError as exc:
            emit(f"mfa/issue_challenge 跳过: {exc.code}")
        resp = ps.post_auth_json(
            MFA_VERIFY_URL,
            {"id": factor_id, "type": "totp", "code": code},
            referer=MFA_PAGE_URL,
            flow=FLOW_MFA_VERIFY,
            step="mfa/verify",
        )
        verified_payload = _json_of(resp)
        emit(f"2FA 已通过，下一步={flow_page_type(verified_payload) or 'unknown'}")
    elif password_page in {"mfa_challenge", "mfa_verify", "2fa"}:
        raise ProtocolError(
            "服务端要求 2FA，但登录会话没有返回 TOTP factor id",
            code="totp_factor_missing",
            retryable=False,
        )
    else:
        emit("账号未启用 TOTP 二次验证，跳过 2FA")

    # 8. Workspace choice for team accounts, then walk to the callback
    stage("等待授权回调")
    verified_payload = _select_workspace_if_needed(ps, verified_payload, log=emit)
    hop = next_hop_url(verified_payload, password_payload)
    if not hop:
        raise ProtocolError(
            "登录流程未返回下一步地址，无法完成 OAuth 回调",
            code="next_hop_missing",
            retryable=False,
        )
    callback_url = follow_to_callback(ps, hop, log=emit)
    emit(f"已命中回调 code={digest(callback_url)}")

    # 9. Consume the callback so NextAuth issues the session cookie
    resp = ps.get(
        callback_url,
        headers=ps.navigate_headers(referer=f"{AUTH_ORIGIN}/", same_origin=False),
        allow_redirects=True,
    )
    ps._raise_for_status(resp, step="消费回调", extra_retry=True)

    # 10. Read the session
    stage("读取 Session")
    result = fetch_session(ps, log=emit)
    result.steps = [
        "providers",
        "csrf",
        "signin",
        "authorize",
        "authorize/continue",
        "password/verify",
        "mfa/verify" if factor_id else "no-mfa",
        "callback",
        "session",
    ]
    return result


def refresh_with_cookie(
    session_token: str,
    *,
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    log: Callable[[str], None] | None = None,
) -> ProtocolLoginResult:
    """Fast refresh of `/api/auth/session` from an existing session cookie."""
    emit = log or (lambda _m: None)
    token = str(session_token or "").strip()
    if not token:
        raise ProtocolError("缺少 session-token Cookie", code="missing_cookie", retryable=False)
    ps = ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        log=emit,
    )
    try:
        ps.session.cookies.set(
            SESSION_COOKIE_NAME, token, domain="chatgpt.com", path="/"
        )
    except Exception as exc:  # pragma: no cover - cookie backend dependent
        raise ProtocolError(f"写入 Cookie 失败: {exc}", code="cookie_set_failed", retryable=False) from exc
    emit("使用已有 session-token Cookie 刷新 /api/auth/session ...")
    headers = ps.nextauth_headers(referer=f"{CHATGPT_ORIGIN}/")
    headers["accept"] = "application/json"
    resp = ps.get(SESSION_URL, headers=headers)
    ps._raise_for_status(resp, step="刷新接口", extra_retry=True)
    data = _json_of(resp)
    if not data.get("accessToken"):
        raise ProtocolError("Cookie 已失效或过期，需要重新用账号密码 + 2FA 登录", code="cookie_expired", retryable=False)
    emit("Cookie 刷新成功，已获取最新 accessToken")
    return ProtocolLoginResult(session=data, session_token=ps.session_token() or token)


