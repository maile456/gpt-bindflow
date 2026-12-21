"""ChatGPT Plus CDK Recharge API client.

Supports:
  - OpenAPI v1 (default):
      POST /api/redeem/check         (CDK inspect)
      POST /api/redeem               (submit recharge -> HTTP 202 task_id)
      GET  /api/redeem/tasks/{id}    (poll task status & logs)
      Direct OpenAI /backend-api/accounts/check for zero-CDK promo eligibility detection
  - Legacy PH5 /api/v1/half/* endpoints when PH5_API_BASE points to a legacy gateway.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter

DEFAULT_PH5_BASE_URL = os.getenv("PH5_API_BASE", "").strip()
ACCOUNTS_CHECK_URL = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"


@dataclass
class Ph5ApiError(RuntimeError):
    message: str
    error_code: str = ""
    http_status: int = 0
    payload: dict[str, Any] | None = None

    def __str__(self) -> str:
        prefix = f"[{self.error_code}] " if self.error_code else ""
        return f"{prefix}{self.message}"


def validate_session_payload(session_obj: Any) -> dict[str, Any]:
    """Validate that session matches /api/auth/session JSON requirements."""
    if not isinstance(session_obj, dict) or not session_obj:
        raise Ph5ApiError("Session 为空或格式无效", error_code="INVALID_SESSION_FORMAT", http_status=400)
    access_token = str(session_obj.get("accessToken") or "").strip()
    has_jwt = access_token.startswith("eyJ") and access_token.count(".") == 2
    has_identity = bool(session_obj.get("user") or session_obj.get("account"))
    has_session_token = bool(session_obj.get("sessionToken"))
    if not ((has_jwt and has_identity) or has_session_token):
        raise Ph5ApiError(
            "Session 缺少标准 3 段式 accessToken (eyJ...) 或 user/account 字段",
            error_code="INVALID_SESSION_FORMAT",
            http_status=400,
        )
    return session_obj


def _parse_openai_promo_check(payload: Any) -> dict[str, Any]:
    """Parse OpenAI /backend-api/accounts/check response into unified promo eligibility dict."""
    accounts = (payload or {}).get("accounts") if isinstance(payload, dict) else None
    if not isinstance(accounts, dict):
        raise Ph5ApiError("OpenAI 账号检查响应缺少 accounts 字段", error_code="BAD_RESPONSE")

    item = accounts.get("default")
    if not isinstance(item, dict):
        item = next((v for k, v in accounts.items() if k != "default" and isinstance(v, dict)), None)
    if not isinstance(item, dict):
        raise Ph5ApiError("OpenAI 账号检查响应缺少默认账号条目", error_code="BAD_RESPONSE")

    account = item.get("account") or {}
    entitlement = item.get("entitlement") or {}
    raw_campaigns = item.get("eligible_promo_campaigns") or {}
    if not isinstance(raw_campaigns, dict):
        raw_campaigns = {}

    plan_type = str(account.get("plan_type") or "").strip().lower()
    sub_plan = str(entitlement.get("subscription_plan") or "").strip().lower()
    is_free = plan_type == "free" or sub_plan == "chatgptfreeplan"

    plus_raw = raw_campaigns.get("plus") if isinstance(raw_campaigns.get("plus"), dict) else None
    eligible = bool(is_free and plus_raw)
    discount_pct = 0.0
    campaign_id = ""
    if eligible and plus_raw:
        meta = plus_raw.get("metadata") or {}
        disc = meta.get("discount") or {}
        try:
            discount_pct = float(disc.get("percentage") or 0.0)
        except Exception:
            discount_pct = 0.0
        campaign_id = str(plus_raw.get("id") or "")

    block_reason = ""
    if not eligible:
        if not is_free:
            block_reason = f"当前已是 {(plan_type or sub_plan or 'paid').upper()} 会员"
        else:
            block_reason = "暂不符合 Plus 半价活动资格"

    return {
        "ok": True,
        "can_redeem": eligible,
        "plus_promo_eligible": eligible,
        "plus_promo_discount_pct": discount_pct,
        "plus_promo_campaign_id": campaign_id,
        "plan_type": plan_type or ("free" if is_free else sub_plan),
        "is_free": is_free,
        "block_reason": block_reason,
    }


class Ph5Client:
    """Thread-safe HTTP client for OpenAPI v1 (and legacy PH5 API)."""

    def __init__(
        self,
        base_url: str = DEFAULT_PH5_BASE_URL,
        *,
        timeout: int = 30,
        max_429_retries: int = 2,
        proxy_getter: Callable[[], str] | None = None,
    ):
        self.base_url = str(base_url or DEFAULT_PH5_BASE_URL).strip().rstrip("/")
        self.timeout = max(10, int(timeout))
        self.max_429_retries = max(0, int(max_429_retries))
        self.proxy_getter = proxy_getter
        self._local = threading.local()

    def _is_legacy_gw9527(self) -> bool:
        return "gw9527" in self.base_url.lower()

    def _session(self) -> requests.Session:
        sess: requests.Session | None = getattr(self._local, "session", None)
        if sess is None:
            sess = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            sess.headers.update(
                {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "chatgpt-session-fetcher/1.1",
                }
            )
            self._local.session = sess
        return sess

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        sess = self._session()
        for attempt in range(self.max_429_retries + 1):
            try:
                resp = sess.request(method, url, json=payload, timeout=self.timeout)
            except Exception as exc:
                raise Ph5ApiError(f"请求充值 API 失败: {type(exc).__name__}: {exc}", error_code="NETWORK_ERROR") from exc

            try:
                data = resp.json()
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}

            if resp.status_code == 429:
                if attempt < self.max_429_retries:
                    time.sleep(3.0 * (attempt + 1))
                    continue
                raise Ph5ApiError(
                    str(data.get("message") or data.get("error") or "请求过于频繁，请稍后再试"),
                    error_code="RATE_LIMITED",
                    http_status=429,
                    payload=data,
                )

            if resp.status_code >= 400 or data.get("ok") is False:
                raw_code = str(data.get("error_code") or data.get("code") or f"HTTP_{resp.status_code}").strip()
                code = {"invalid_code": "CDK_INVALID", "not_found": "CDK_NOT_FOUND", "code_not_found": "CDK_NOT_FOUND", "already_used": "CDK_UNAVAILABLE", "used": "CDK_UNAVAILABLE", "code_unavailable": "CDK_UNAVAILABLE", "code_used": "CDK_UNAVAILABLE", "code_invalid": "CDK_INVALID", "code_expired": "CDK_INVALID"}.get(raw_code.lower(), raw_code)
                msg = str(data.get("message") or data.get("error") or f"HTTP {resp.status_code}").strip()
                raise Ph5ApiError(msg, error_code=code, http_status=resp.status_code, payload=data)

            return data
        raise Ph5ApiError("请求过于频繁，请稍后再试", error_code="RATE_LIMITED", http_status=429)

    def inspect_cdk(self, cdk: str) -> dict[str, Any]:
        code = str(cdk).strip()
        if self._is_legacy_gw9527():
            return self._request("POST", "/api/v1/half/cdk/inspect", {"cdk": code})

        data = self._request("POST", "/api/redeem/check", {"code": code})
        st = str(data.get("status") or "").strip().lower()
        usable = bool(data.get("can_redeem")) or st == "unused"
        sku = str(data.get("sku") or "").strip()
        return {
            **data,
            "usable": usable,
            "status": st or ("unused" if usable else "invalid"),
            "plan_label": sku or str(data.get("plan_label") or ""),
            "status_text": str(data.get("status_text") or st),
        }

    def inspect_session(self, session_obj: dict[str, Any]) -> dict[str, Any]:
        validated = validate_session_payload(session_obj)
        if self._is_legacy_gw9527():
            return self._request("POST", "/api/v1/half/session/inspect", {"session": validated})

        # Direct OpenAI /backend-api/accounts/check probe (works even when CDK stock is 0)
        access_token = str(validated.get("accessToken") or "").strip()
        if not access_token:
            raise Ph5ApiError("Session 缺少 accessToken，无法检测半价资格", error_code="INVALID_SESSION_FORMAT", http_status=400)

        from .protocol_login import ProtocolSession

        last_err: Exception | None = None
        for attempt in range(3):
            proxy = self.proxy_getter() if callable(self.proxy_getter) else ""
            try:
                ps = ProtocolSession(proxy=proxy, timeout=min(self.timeout, 30))
                resp = ps.request(
                    "GET",
                    f"{ACCOUNTS_CHECK_URL}?timezone_offset_min=0",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "*/*",
                        "Referer": "https://chatgpt.com/",
                        "Origin": "https://chatgpt.com",
                        "oai-language": "en-US",
                    },
                )
                status = int(getattr(resp, "status_code", 0) or 0)
                if status == 401:
                    raise Ph5ApiError("Session 已过期 (HTTP 401)，请先刷新 Session", error_code="SESSION_EXPIRED", http_status=401)
                if status in {403, 429, 500, 502, 503, 504}:
                    last_err = Ph5ApiError(f"OpenAI 资格接口返回 HTTP {status}", error_code=f"HTTP_{status}", http_status=status)
                    if attempt < 2:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    raise last_err
                if status >= 400:
                    raise Ph5ApiError(f"OpenAI 资格接口返回 HTTP {status}", error_code=f"HTTP_{status}", http_status=status)
                return _parse_openai_promo_check(resp.json())
            except Ph5ApiError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt < 2:
                    time.sleep(1.2 * (attempt + 1))
                    continue
        raise Ph5ApiError(f"半价资格检测失败: {last_err}", error_code="NETWORK_ERROR")

    def submit_recharge(self, cdk: str, session_obj: dict[str, Any]) -> dict[str, Any]:
        code = str(cdk).strip()
        validated = validate_session_payload(session_obj)
        if self._is_legacy_gw9527():
            return self._request("POST", "/api/v1/half/recharge", {"cdk": code, "session": validated})

        # OpenAPI v1 POST /api/redeem expects session as a JSON string
        return self._request(
            "POST",
            "/api/redeem",
            {
                "code": code,
                "session": json.dumps(validated, ensure_ascii=False),
            },
        )

    def get_task(self, task_id: str) -> dict[str, Any]:
        tid = str(task_id).strip()
        if self._is_legacy_gw9527():
            return self._request("GET", f"/api/v1/half/task/{tid}")

        data = self._request("GET", f"/api/redeem/tasks/{tid}")
        raw_status = str(data.get("status") or "running").strip().lower()
        if raw_status in {"queued", "pending", "processing", "running"}:
            norm_status = "running"
        elif raw_status in {"succeeded", "success", "completed", "done"}:
            norm_status = "success"
        else:
            norm_status = "failed"

        raw_logs = data.get("logs") if isinstance(data.get("logs"), list) else []
        norm_logs = []
        for entry in raw_logs:
            if isinstance(entry, dict):
                e = dict(entry)
                if not e.get("step") and e.get("stage"):
                    e["step"] = e["stage"]
                norm_logs.append(e)

        # OpenAPI v1 guarantees failed tasks do not consume the card (except unknown/already used)
        cdk_released = bool(data.get("cdk_released"))
        if norm_status == "failed" and raw_status != "unknown" and "cdk_released" not in data:
            cdk_released = True

        return {
            **data,
            "status": norm_status,
            "raw_status": raw_status,
            "logs": norm_logs,
            "order_id": str(data.get("order_id") or data.get("id") or tid),
            "cdk_released": cdk_released,
            "error": str(data.get("error") or data.get("message") or data.get("status_text") or ""),
        }
