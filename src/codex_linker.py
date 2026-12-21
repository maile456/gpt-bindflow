"""Integration bridge linking Plus upgrades (5020) to Codex Auto SMS Receiver (5015)."""
from __future__ import annotations

import http.cookiejar
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import Settings
try:
    from .db import SessionDB
except ImportError:
    SessionDB = Any  # type: ignore[misc,assignment]


class CodexLinkError(RuntimeError):
    """Raised when communicating with the Codex SMS receiver fails."""


class CodexReceiverHttpClient:
    """Thread-safe HTTP/Cookie client for Codex Auto SMS Receiver."""

    def __init__(self, base_url: str, password: str = "", *, timeout: float = 15.0):
        self.base_url = str(base_url or "").strip().rstrip("/")
        self.password = str(password or "").strip()
        self.timeout = max(3.0, float(timeout))
        self._lock = threading.Lock()
        self._jar = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._jar))
        self._logged_in = False

    def configure(self, base_url: str, password: str = "") -> None:
        clean_url = str(base_url or "").strip().rstrip("/")
        clean_pwd = str(password or "").strip()
        with self._lock:
            if clean_url != self.base_url or clean_pwd != self.password:
                self.base_url = clean_url
                self.password = clean_pwd
                self._jar = http.cookiejar.CookieJar()
                self._opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._jar))
                self._logged_in = False

    def _login_locked(self) -> None:
        if not self.base_url:
            raise CodexLinkError("未配置接码机地址 (CODEX_RECEIVER_URL)")
        if not self.password:
            self._logged_in = True
            return
        body = json.dumps({"password": self.password}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/login",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                if resp.status >= 400:
                    raise CodexLinkError(f"接码机登录失败 (HTTP {resp.status})")
        except urllib.error.HTTPError as exc:
            raise CodexLinkError(f"接码机管理密码错误或拒绝登录 (HTTP {exc.code})") from exc
        except urllib.error.URLError as exc:
            raise CodexLinkError(f"无法连接接码机: {exc.reason}") from exc
        self._logged_in = True

    def _request_json(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.base_url:
            raise CodexLinkError("未配置接码机地址 (CODEX_RECEIVER_URL)")
        raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json"}
        if raw_body is not None:
            headers["Content-Type"] = "application/json"

        with self._lock:
            if self.password and not self._logged_in and path != "/health":
                self._login_locked()
            for attempt in range(2):
                req = urllib.request.Request(
                    f"{self.base_url}{path}",
                    data=raw_body,
                    headers=headers,
                    method=method,
                )
                try:
                    with self._opener.open(req, timeout=self.timeout) as resp:
                        text = resp.read().decode("utf-8", errors="replace")
                        return json.loads(text) if text.strip() else {"ok": True}
                except urllib.error.HTTPError as exc:
                    err_text = exc.read().decode("utf-8", errors="replace")
                    if exc.code == 401 and attempt == 0 and self.password and path != "/health":
                        self._logged_in = False
                        self._login_locked()
                        continue
                    try:
                        err_json = json.loads(err_text)
                        msg = str(err_json.get("message") or err_json.get("error") or f"HTTP {exc.code}")
                    except Exception:
                        msg = err_text[:200] or f"HTTP {exc.code}"
                    raise CodexLinkError(msg) from exc
                except urllib.error.URLError as exc:
                    raise CodexLinkError(f"连接接码机失败: {exc.reason}") from exc
        raise CodexLinkError("接码机请求未返回结果")

    def health(self) -> dict[str, Any]:
        return self._request_json("GET", "/health")

    def overview(self) -> dict[str, Any]:
        return self._request_json("GET", "/api/overview")

    def import_accounts(self, lines: list[str], *, source: str = "password_totp") -> dict[str, Any]:
        return self._request_json("POST", "/api/accounts/import", {"source": source, "text": "\n".join(lines)})

    def submit_account(
        self,
        email: str,
        *,
        force: bool = False,
        concurrency: int | None = None,
        retry_limit: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"email": email, "force": bool(force)}
        if concurrency is not None:
            payload["concurrency"] = int(concurrency)
        if retry_limit is not None:
            payload["retry_limit"] = int(retry_limit)
        return self._request_json("POST", "/api/v1/integration/accounts/submit", payload)

    def status_batch(self, emails: list[str]) -> dict[str, dict[str, Any]]:
        res = self._request_json("POST", "/api/v1/integration/accounts/status-batch", {"emails": emails})
        accounts = res.get("accounts")
        return accounts if isinstance(accounts, dict) else {}


class CodexLinker:
    """Orchestrates pushing upgraded Plus accounts to 5015 and syncing SMS status back."""

    def __init__(
        self,
        settings: Settings,
        db: SessionDB,
        *,
        client: Any = None,
        poll_interval: float = 4.0,
    ):
        self.settings = settings
        self.db = db
        self._custom_client = client
        self._http_client = client or CodexReceiverHttpClient(
            settings.get("CODEX_RECEIVER_URL", ""),
            settings.get("CODEX_RECEIVER_PASSWORD", ""),
        )
        self.poll_interval = max(0.5, float(poll_interval))
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._poller_thread: threading.Thread | None = None
        self._sync_lock = threading.Lock()

    def _client(self):
        if self._custom_client is not None:
            return self._custom_client
        url = self.settings.get("CODEX_RECEIVER_URL", "").strip()
        pwd = self.settings.get("CODEX_RECEIVER_PASSWORD", "").strip()
        self._http_client.configure(url, pwd)
        return self._http_client

    def is_configured(self) -> bool:
        if self._custom_client is not None:
            return True
        return bool(self.settings.get("CODEX_RECEIVER_URL", "").strip())

    def auto_push_enabled(self) -> bool:
        if not self.is_configured():
            return False
        return self.settings.get_bool("CODEX_AUTO_PUSH", True)

    def status_snapshot(self) -> dict[str, Any]:
        pending = len(self.db.list_codex_pending_sync()) if self.is_configured() else 0
        return {
            "configured": self.is_configured(),
            "url": self.settings.get("CODEX_RECEIVER_URL", "").strip(),
            "auto_push": self.settings.get_bool("CODEX_AUTO_PUSH", True),
            "pending_sync": pending,
        }

    def start_poller(self) -> None:
        if self._poller_thread is not None and self._poller_thread.is_alive():
            return
        self._stop_event.clear()
        t = threading.Thread(target=self._poll_loop, name="codex-link-poller", daemon=True)
        t.start()
        self._poller_thread = t

    def stop_poller(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self.is_configured():
                    pending = self.db.list_codex_pending_sync()
                    if pending:
                        self.sync_accounts([r["id"] for r in pending])
            except Exception:
                pass
            self._wake_event.wait(self.poll_interval)
            self._wake_event.clear()

    def test_connection(self) -> dict[str, Any]:
        client = self._client()
        health = client.health()
        overview = client.overview()
        return {
            "ok": True,
            "service": str(health.get("service") or "codex-auto-sms-receiver"),
            "pipeline_active": bool((overview.get("pipeline") or {}).get("active")),
            "accounts_total": int(((overview.get("summary") or overview.get("counts") or {}).get("total") or 0)),
        }

    def _apply_remote_status(self, account: dict[str, Any], remote: dict[str, Any]) -> None:
        aid = str(account["id"])
        was_verified = bool(account.get("codex_phone_verified"))
        state = str(remote.get("state") or "idle").strip().lower()
        phone_verified = bool(remote.get("phone_verified"))
        phone_number = str(remote.get("phone_number") or "").strip()
        credential_ready = bool(remote.get("credential_ready"))
        task = remote.get("task") if isinstance(remote.get("task"), dict) else {}
        stage = str(task.get("stage") or "").strip()
        msg = str(task.get("message") or "").strip()
        display_msg = f"[{stage}] {msg}".strip() if (stage and msg and stage not in msg) else (msg or stage)
        if phone_verified and not display_msg:
            display_msg = f"已接码 {phone_number}".strip()
        self.db.update_codex_status(
            aid,
            status=state,
            phone_verified=phone_verified,
            phone_number=phone_number,
            credential_ready=credential_ready,
            message=display_msg,
            synced=True,
        )
        if phone_verified and not was_verified:
            self.db.append_log(aid, f"[联动接码] ✅ 已完成接码 {phone_number}（可作为最终成品导出）")

    def push_accounts(self, account_ids: list[str], *, force: bool = False) -> dict[str, Any]:
        if not self.is_configured():
            raise CodexLinkError("请先在「代理与配置」中填写接码机地址 (例如 http://127.0.0.1:5015)")
        unique_ids = list(dict.fromkeys(str(x).strip() for x in account_ids if str(x).strip()))
        rows: list[dict[str, Any]] = []
        skipped = 0
        for aid in unique_ids:
            acc = self.db.get_account(aid, include_secrets=True)
            if not acc or not acc.get("email") or not acc.get("password") or not acc.get("totp_secret"):
                skipped += 1
                continue
            rows.append(acc)
        if not rows:
            raise ValueError("所选账号缺少账密或 2FA 密钥，无法推送至接码机")

        client = self._client()
        conc = self.settings.get_int("CODEX_INTEGRATION_CONCURRENCY", 3, minimum=1, maximum=10)
        retry = self.settings.get_int("CODEX_INTEGRATION_RETRY_LIMIT", 2, minimum=0, maximum=3)

        # Batch import fresh email----password----2fa lines (always pushes latest rebound 2FA!)
        for offset in range(0, len(rows), 200):
            chunk = rows[offset : offset + 200]
            lines = [f"{r['email']}----{r['password']}----{r['totp_secret']}" for r in chunk]
            client.import_accounts(lines, source="password_totp")

        pushed = 0
        already_ready = 0
        failed = 0
        errors: list[str] = []
        for acc in rows:
            aid = acc["id"]
            email = acc["email"]
            try:
                res = client.submit_account(
                    email,
                    force=force,
                    concurrency=conc,
                    retry_limit=retry,
                )
                remote = res.get("account") if isinstance(res, dict) else None
                self.db.update_codex_status(aid, pushed=True)
                if isinstance(remote, dict):
                    self._apply_remote_status(acc, remote)
                    if remote.get("phone_verified"):
                        already_ready += 1
                    else:
                        pushed += 1
                else:
                    self.db.update_codex_status(aid, status="queued", message="已推送至接码机排队", pushed=True, synced=True)
                    pushed += 1
                started_flag = bool(res.get("started")) if isinstance(res, dict) else True
                self.db.append_log(
                    aid,
                    f"[联动接码] {'已送去接码机排队执行' if started_flag else '接码机已有队列/凭证，已同步最新状态'}",
                )
            except Exception as exc:
                failed += 1
                err = str(exc)
                errors.append(f"{email}: {err}")
                self.db.update_codex_status(aid, status="failed", message=f"推送失败: {err}", synced=True)
                self.db.append_log(aid, f"[联动接码] 推送接码机失败: {err}", level="WARNING")

        self._wake_event.set()
        return {
            "total": len(rows),
            "pushed": pushed,
            "already_ready": already_ready,
            "skipped": skipped,
            "failed": failed,
            "errors": errors[:10],
        }

    def push_account(self, account_id: str, *, force: bool = False) -> dict[str, Any]:
        return self.push_accounts([account_id], force=force)

    def sync_accounts(self, account_ids: list[str] | None = None, *, include_all_plus: bool = False) -> dict[str, Any]:
        if not self.is_configured():
            raise CodexLinkError("未配置接码机地址")
        with self._sync_lock:
            if account_ids:
                want = {str(x) for x in account_ids}
                targets = [r for r in self.db.list_accounts(status_filter="all") if r["id"] in want]
            elif include_all_plus:
                targets = self.db.list_accounts(status_filter="stage_plus")
            else:
                targets = self.db.list_codex_pending_sync()
            if not targets:
                return {"checked": 0, "updated": 0, "verified": 0}

            client = self._client()
            by_email = {str(r["email"]).strip().casefold(): r for r in targets}
            emails = [str(r["email"]) for r in targets]
            updated = 0
            verified = 0
            for offset in range(0, len(emails), 200):
                chunk = emails[offset : offset + 200]
                remote_map = client.status_batch(chunk)
                for em_key, remote in remote_map.items():
                    acc = by_email.get(str(em_key).strip().casefold())
                    if not acc or not isinstance(remote, dict):
                        continue
                    self._apply_remote_status(acc, remote)
                    updated += 1
                    if remote.get("phone_verified"):
                        verified += 1
            return {"checked": len(targets), "updated": updated, "verified": verified}
