"""Pure-protocol ChatGPT account operations (2FA rebind, conversations, sessions).

All calls are same-origin `https://chatgpt.com/backend-api/...` requests that
need only:
  Authorization: Bearer <accessToken>
  ChatGPT-Account-ID: <jwt https://api.openai.com/auth.chatgpt_account_id>
  oai-device-id: <device id>
  + the web session cookie

Endpoints (verified against the live service):
  GET   /backend-api/me
  GET   /backend-api/accounts/check/v4-2023-04-27
  GET   /backend-api/accounts/mfa_info
  POST  /backend-api/accounts/mfa/user/disable_in_house      {"factor_id"}
  POST  /backend-api/accounts/mfa/enroll                     {"factor_type":"totp","source":"settings"}
  POST  /backend-api/accounts/mfa/user/activate_enrollment   {"factor_type":"totp","session_id","code","source"}
  GET   /backend-api/conversations?offset&limit&order
  PATCH /backend-api/conversation/{id}                       {"is_visible":false}
  PATCH /backend-api/conversations                           {"is_visible":false}
  GET   /backend-api/accounts/sessions
  POST  /backend-api/accounts/logout_all
  POST  /backend-api/accounts/logout
"""
from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any, Callable

from .protocol_login import ProtocolSession
from .totp import current_totp

BACKEND = "https://chatgpt.com/backend-api"
CHECK_URL = f"{BACKEND}/accounts/check/v4-2023-04-27"
MFA_INFO_URL = f"{BACKEND}/accounts/mfa_info"
MFA_DISABLE_URL = f"{BACKEND}/accounts/mfa/user/disable_in_house"
MFA_ENROLL_URL = f"{BACKEND}/accounts/mfa/enroll"
MFA_ACTIVATE_URL = f"{BACKEND}/accounts/mfa/user/activate_enrollment"
CONVERSATIONS_URL = f"{BACKEND}/conversations"
SESSIONS_URL = f"{BACKEND}/accounts/sessions"
LOGOUT_ALL_URL = f"{BACKEND}/accounts/logout_all"

# The auth service rejects mfa writes when the password was verified longer ago
# than this window, so the whole rebind must run on a freshly minted token.
PWD_AUTH_WINDOW_SECONDS = 180


class OpsError(RuntimeError):
    """Structured backend-api failure."""

    def __init__(self, message: str, *, code: str = "ops_failed", status: int = 0, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.status = int(status or 0)
        self.retryable = bool(retryable)


class PwdAuthExpired(OpsError):
    """The access token's pwd_auth_time is outside the 180s window."""

    def __init__(self, age_seconds: int):
        super().__init__(
            f"登录凭证已过期 {age_seconds}s（窗口 {PWD_AUTH_WINDOW_SECONDS}s），未改动任何 2FA",
            code="pwd_auth_time_expired",
        )
        self.age_seconds = age_seconds


class RebindPendingActivation(OpsError):
    """Old factor removed and a new secret issued, but activation did not confirm."""

    def __init__(self, secret: str, detail: str):
        super().__init__(
            f"旧 2FA 已移除、新秘钥已生成但激活未确认（{detail}）。新秘钥: {secret}",
            code="rebind_pending_activation",
        )
        self.secret = secret


class RebindFactorClearedError(OpsError):
    """Old factor removed, but enrolling a new secret failed before any secret was returned."""

    def __init__(self, old_factor_ids: list[str], detail: str):
        super().__init__(
            f"旧 2FA 因子已移除，但生成新秘钥失败（{detail}）。请勿再使用旧 2FA 重试，请通过有效会话或邮箱验证码登录后再换绑",
            code="mfa_cleared_enroll_failed",
            retryable=False,
        )
        self.old_factor_ids = list(old_factor_ids)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode (without verifying) an accessToken JWT payload."""
    text = str(token or "").strip()
    if text.count(".") < 2:
        return {}
    try:
        seg = text.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def token_auth_claims(token: str) -> dict[str, Any]:
    claims = decode_access_token(token)
    auth = claims.get("https://api.openai.com/auth")
    return auth if isinstance(auth, dict) else {}


def pwd_auth_time_ms(token: str) -> int:
    """`pwd_auth_time` in milliseconds (tolerates a seconds-based payload)."""
    claims = decode_access_token(token)
    raw = claims.get("pwd_auth_time")
    if isinstance(raw, (int, float)) and raw > 0:
        return int(raw * 1000) if raw < 1e12 else int(raw)
    # Fall back to iat when the claim is absent.
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and iat > 0:
        return int(iat * 1000)
    return 0


def check_pwd_auth_window(access_token: str, *, now_ms: int | None = None) -> int:
    """Return the token age in seconds and raise when it left the 180s window."""
    stamp = pwd_auth_time_ms(access_token)
    if not stamp:
        return 0
    now = int(now_ms if now_ms is not None else time.time() * 1000)
    age_ms = now - stamp
    if age_ms > PWD_AUTH_WINDOW_SECONDS * 1000:
        raise PwdAuthExpired(int(age_ms / 1000))
    return int(max(0, age_ms / 1000))


def plan_from_check(data: dict[str, Any], *, jwt_plan: str = "", active_account_id: str = "") -> dict[str, Any]:
    """Normalize `/accounts/check` into a plan summary."""
    accounts = data.get("accounts") if isinstance(data, dict) else None
    if not isinstance(accounts, dict):
        accounts = {}
    keys = [k for k in accounts if k != "default"] or list(accounts.keys())
    ordering = data.get("account_ordering") if isinstance(data, dict) else None
    ordering = ordering if isinstance(ordering, list) else []

    primary_id = ""
    if active_account_id and active_account_id in accounts:
        primary_id = active_account_id
    else:
        primary_id = next((i for i in ordering if i in accounts), "") or (keys[0] if keys else "")

    primary_plan = ""
    if primary_id:
        entry = accounts.get(primary_id) or {}
        plan_type = str((entry.get("account") or {}).get("plan_type") or "").lower()
        has_sub = (entry.get("entitlement") or {}).get("has_active_subscription")
        primary_plan = "free" if (plan_type == "plus" and has_sub is False) else plan_type

    has_plus = False
    has_personal_plus = False
    active_until = ""
    for key in keys:
        entry = accounts.get(key) or {}
        plan_type = str((entry.get("account") or {}).get("plan_type") or "").lower()
        ent = entry.get("entitlement") or {}
        sub_plan = str(ent.get("subscription_plan") or "").lower()
        has_active = ent.get("has_active_subscription")
        structure = str((entry.get("account") or {}).get("structure") or "").lower()
        if (plan_type == "plus" or "plus" in sub_plan) and has_active is not False:
            has_plus = True
            if not active_until:
                active_until = str(ent.get("expires_at") or ent.get("active_until") or "").strip()
            if structure in {"personal", ""}:
                has_personal_plus = True

    jwt_norm = str(jwt_plan or "").lower()
    return {
        "accounts_checked": len(keys),
        "primary_plan": primary_plan or jwt_norm or ("plus" if jwt_plan else "free"),
        "jwt_plan": jwt_norm,
        "has_active_plus": bool(has_plus or jwt_norm == "plus"),
        "has_personal_plus": bool(has_personal_plus or jwt_norm == "plus"),
        "active_until": active_until,
        "account_ids": keys,
    }


def fresh_totp(secret: str, *, min_remaining: int = 5) -> tuple[str, int]:
    """Return a TOTP code that is safe to submit right now, plus its remaining TTL."""
    def _gen() -> tuple[str, int]:
        now = int(time.time())
        return current_totp(secret), 30 - (now % 30)

    code, remaining = _gen()
    if remaining < min_remaining:
        time.sleep(remaining + 2)
        code, remaining = _gen()
    elif remaining >= 29:
        # Avoid the 0~1s boundary in case the local clock leads the server.
        time.sleep(1.8)
        code, remaining = _gen()
    return code, remaining


class BackendClient:
    """Same-origin `/backend-api` client bound to one logged-in web session."""

    def __init__(
        self,
        ps: ProtocolSession,
        access_token: str,
        *,
        account_id: str = "",
        log: Callable[[str], None] | None = None,
    ):
        self.ps = ps
        self.access_token = str(access_token or "").strip()
        self.account_id = str(account_id or "").strip() or str(
            token_auth_claims(self.access_token).get("chatgpt_account_id") or ""
        )
        self.log = log or (lambda _m: None)

    # ---------------- transport ----------------

    def headers(self, *, referer: str = "https://chatgpt.com/") -> dict[str, str]:
        headers = {
            "authorization": f"Bearer {self.access_token}",
            "content-type": "application/json",
            "accept": "*/*",
            "origin": "https://chatgpt.com",
            "referer": referer,
            "oai-device-id": self.ps.device_id,
            "oai-language": str(self.ps.profile.get("navigator_language") or "en-US"),
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "x-openai-target-path": "/backend-api/",
            "x-openai-target-route": "/backend-api/",
        }
        if self.account_id:
            headers["ChatGPT-Account-ID"] = self.account_id
        return headers

    def call(
        self,
        method: str,
        url: str,
        *,
        body: Any = None,
        referer: str = "https://chatgpt.com/",
        allow_status: tuple[int, ...] = (),
    ) -> tuple[int, Any]:
        payload = None
        if body is not None:
            payload = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        resp = self.ps.request(method, url, headers=self.headers(referer=referer), data=payload)
        status = int(getattr(resp, "status_code", 0) or 0)
        text = str(getattr(resp, "text", "") or "")
        try:
            data = resp.json()
        except Exception:
            data = {"_raw": text[:400]}
        if status >= 400 and status not in allow_status:
            code = ""
            if isinstance(data, dict):
                err = data.get("error")
                code = str((err or {}).get("code") if isinstance(err, dict) else data.get("detail") or "") or ""
            raise OpsError(
                f"{method} {url.split('?')[0]} 失败 HTTP {status} {code}: {text[:240]}",
                code=f"http_{status}",
                status=status,
                retryable=status in {429, 500, 502, 503, 504},
            )
        return status, data

    # ---------------- reads ----------------

    def me(self) -> dict[str, Any]:
        return self.call("GET", f"{BACKEND}/me")[1] or {}

    def check(self) -> dict[str, Any]:
        return self.call("GET", CHECK_URL)[1] or {}

    def plan(self) -> dict[str, Any]:
        jwt_plan = str(token_auth_claims(self.access_token).get("chatgpt_plan_type") or "")
        data = self.check()
        return plan_from_check(data, jwt_plan=jwt_plan, active_account_id=self.account_id)

    def mfa_info(self) -> dict[str, Any]:
        return self.call("GET", MFA_INFO_URL)[1] or {}

    def totp_factors(self) -> list[dict[str, Any]]:
        info = self.mfa_info()
        factors = info.get("factors") or {}
        items = factors.get("totp") or []
        return [f for f in items if isinstance(f, dict) and f.get("id")]

    def sessions(self) -> dict[str, Any]:
        return self.call("GET", SESSIONS_URL)[1] or {}

    def conversations(self, *, limit: int = 50) -> list[dict[str, Any]]:
        url = f"{CONVERSATIONS_URL}?offset=0&limit={int(limit)}&order=updated"
        data = self.call("GET", url)[1] or {}
        items = data.get("items")
        return items if isinstance(items, list) else []

    # ---------------- mfa ----------------

    def disable_totp(self, factor_id: str) -> None:
        self.call(
            "POST",
            MFA_DISABLE_URL,
            body={"factor_id": factor_id},
            referer="https://chatgpt.com/#settings/Security",
        )

    def enroll_totp(self) -> dict[str, Any]:
        status, data = self.call(
            "POST",
            MFA_ENROLL_URL,
            body={"factor_type": "totp", "source": "settings"},
            referer="https://chatgpt.com/#settings/Security",
        )
        secret = str((data or {}).get("secret") or "")
        session_id = str((data or {}).get("session_id") or "")
        if not secret or not session_id:
            raise OpsError(
                f"enroll 未返回完整秘钥/会话 (status={status}): {json.dumps(data, ensure_ascii=False)[:200]}",
                code="enroll_missing_secret",
                status=status,
            )
        return {"secret": secret, "session_id": session_id}

    def activate_totp(self, session_id: str, code: str) -> tuple[bool, dict[str, Any]]:
        status, data = self.call(
            "POST",
            MFA_ACTIVATE_URL,
            body={
                "factor_type": "totp",
                "session_id": session_id,
                "code": str(code),
                "source": "settings",
            },
            referer="https://chatgpt.com/#settings/Security",
            allow_status=tuple(range(400, 600)),
        )
        ok = status < 400 and bool(
            (data or {}).get("success") is True or (data or {}).get("id") or (data or {}).get("factor_id")
        )
        return ok, (data or {})

    # ---------------- conversations ----------------

    def hide_conversation(self, conversation_id: str) -> None:
        self.call(
            "PATCH",
            f"{CONVERSATIONS_URL.rsplit('/', 1)[0]}/conversation/{conversation_id}",
            body={"is_visible": False},
        )

    def hide_all_conversations(self) -> None:
        self.call("PATCH", CONVERSATIONS_URL, body={"is_visible": False})

    # ---------------- sessions ----------------

    def logout_all(self) -> None:
        self.call("POST", LOGOUT_ALL_URL, body={}, referer="https://chatgpt.com/#settings/Security")

    def logout_current(self) -> None:
        self.call("POST", f"{BACKEND}/accounts/logout", body={}, referer="https://chatgpt.com/")


@dataclass
class RebindResult:
    old_factor_ids: list[str]
    new_secret: str
    verified_via_mfa_info: bool = False
    attempts: int = 1


def rebind_totp(
    client: BackendClient,
    *,
    require_fresh_pwd: bool = True,
    max_activation_attempts: int = 3,
    log: Callable[[str], None] | None = None,
    on_enrolled: Callable[[str], None] | None = None,
    on_activated: Callable[[str], None] | None = None,
) -> RebindResult:
    """Atomically replace every TOTP factor: disable → enroll → activate."""
    emit = log or client.log
    if require_fresh_pwd:
        age = check_pwd_auth_window(client.access_token)
        if age > PWD_AUTH_WINDOW_SECONDS - 15:
            raise PwdAuthExpired(age)
        emit(f"pwd_auth_time 距今 {age}s（窗口 {PWD_AUTH_WINDOW_SECONDS}s）")

    factors = client.totp_factors()
    old_ids = [str(f["id"]) for f in factors]
    emit(f"当前 TOTP 因子 {len(old_ids)} 个: {', '.join(i[:8] + '…' for i in old_ids) or '无'}")

    for factor_id in old_ids:
        client.disable_totp(factor_id)
        emit(f"已移除旧因子 {factor_id[:8]}…")

    try:
        enrolled = client.enroll_totp()
    except OpsError as exc:
        if old_ids:
            raise RebindFactorClearedError(old_ids, str(exc)) from exc
        raise
    secret, session_id = enrolled["secret"], enrolled["session_id"]
    emit(f"新秘钥已生成 {secret[:6]}…{secret[-4:]}（session_id={session_id[:8]}…）")
    if on_enrolled:
        try:
            on_enrolled(secret)
        except Exception:
            pass

    verified = False
    attempts = 0
    for attempt in range(1, max(1, max_activation_attempts) + 1):
        attempts = attempt
        code, remaining = fresh_totp(secret)
        emit(f"提交激活码 {code}（剩余 {remaining}s，第 {attempt} 次）")
        ok, data = client.activate_totp(session_id, code)
        if ok:
            emit("新 2FA 激活成功")
            if on_activated:
                try:
                    on_activated(secret)
                except Exception:
                    pass
            return RebindResult(old_factor_ids=old_ids, new_secret=secret, attempts=attempt)
        emit(f"激活返回未成功（status/body: {json.dumps(data, ensure_ascii=False)[:160]}），核验 mfa_info")
        # The write may have landed despite a transport hiccup; verify.
        try:
            info = client.mfa_info()
            current = [f for f in (info.get("factors") or {}).get("totp") or [] if f.get("id")]
            fresh_ids = [f["id"] for f in current if f["id"] not in old_ids]
            if info.get("mfa_enabled") and fresh_ids:
                emit(f"mfa_info 核验通过，新因子 {fresh_ids[0][:8]}… 已存在")
                verified = True
                if on_activated:
                    try:
                        on_activated(secret)
                    except Exception:
                        pass
                return RebindResult(
                    old_factor_ids=old_ids,
                    new_secret=secret,
                    verified_via_mfa_info=True,
                    attempts=attempt,
                )
        except OpsError as exc:
            emit(f"mfa_info 核验失败: {exc}")
        time.sleep(1.0)

    raise RebindPendingActivation(secret, f"{attempts} 次激活均未确认")


def clear_conversations(client: BackendClient, *, max_rounds: int = 6, log: Callable[[str], None] | None = None) -> int:
    """Hide every conversation until the list is empty."""
    emit = log or client.log
    removed = 0
    for _ in range(max(1, max_rounds)):
        items = client.conversations(limit=50)
        if not items:
            break
        for item in items:
            conv_id = str(item.get("id") or "")
            if not conv_id:
                continue
            try:
                client.hide_conversation(conv_id)
            except OpsError as exc:
                emit(f"隐藏对话 {conv_id[:8]}… 失败: {exc.code}")
        try:
            client.hide_all_conversations()
        except OpsError:
            pass
        removed += len(items)
        emit(f"已清理 {len(items)} 条对话（累计 {removed}）")
    remaining = len(client.conversations(limit=10))
    emit(f"对话清理完成：本次处理 {removed} 条，剩余 {remaining} 条")
    return removed


def logout_all_devices(client: BackendClient, *, log: Callable[[str], None] | None = None) -> int:
    """Revoke every active session for the account."""
    emit = log or client.log
    devices: list[dict[str, Any]] = []
    try:
        data = client.sessions()
        devices = [d for d in (data.get("devices") or []) if isinstance(d, dict)]
        emit(f"活动会话设备 {len(devices)} 台")
    except OpsError as exc:
        emit(f"读取活动会话失败（继续执行登出）: {exc.code}")
    client.logout_all()
    emit("已提交全设备登出")
    return len(devices)
