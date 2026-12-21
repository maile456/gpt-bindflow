"""End-to-end protocol workflow: fresh login → 2FA rebind → wipe conversations → logout all.

The whole chain is bound by the server's `pwd_auth_time <= 180s` rule, so it must
run on the token that was just minted by the password + TOTP login. No browser is
involved at any step.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .chatgpt_ops import (
    BackendClient,
    OpsError,
    RebindPendingActivation,
    check_pwd_auth_window,
    clear_conversations,
    logout_all_devices,
    rebind_totp,
)
from .protocol_login import ProtocolLoginResult, ProtocolSession, login_with_password
from .sentinel import DEFAULT_SENTINEL_SV


@dataclass
class RebindOutcome:
    ok: bool
    email: str
    plan: dict[str, Any] = field(default_factory=dict)
    old_factor_ids: list[str] = field(default_factory=list)
    new_secret: str = ""
    rebind_ok: bool = False
    verified_via_mfa_info: bool = False
    conversations_cleared: int = 0
    logged_out_devices: int = 0
    elapsed_seconds: float = 0.0
    skipped: str = ""
    error: str = ""
    error_code: str = ""
    steps: list[str] = field(default_factory=list)
    session_payload: dict[str, Any] | None = None
    session_token: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "email": self.email,
            "plan": self.plan,
            "old_factor_ids": self.old_factor_ids,
            "new_totp_secret": self.new_secret,
            "rebind_ok": self.rebind_ok,
            "verified_via_mfa_info": self.verified_via_mfa_info,
            "conversations_cleared": self.conversations_cleared,
            "logged_out_devices": self.logged_out_devices,
            "elapsed_seconds": round(self.elapsed_seconds, 1),
            "skipped": self.skipped,
            "error": self.error,
            "error_code": self.error_code,
            "steps": self.steps,
        }


def rebind_account(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str = "",
    timeout: float = 40,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    clear_chats: bool = True,
    logout_all: bool = True,
    require_plus: bool = False,
    keep_session: bool = False,
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    on_enrolled: Callable[[str], None] | None = None,
    on_activated: Callable[[str], None] | None = None,
    login_result: ProtocolLoginResult | None = None,
    session: ProtocolSession | None = None,
) -> RebindOutcome:
    """Log in (unless a fresh session is supplied), then rebind 2FA and clean up."""
    started = time.time()
    emit = log or (lambda _m: None)
    steps: list[str] = []
    outcome = RebindOutcome(ok=False, email=email)

    def stage(name: str) -> None:
        steps.append(name)
        if stage_cb:
            stage_cb(name)
        emit(name)

    # 1. Fresh login — pwd_auth_time must be seconds old, not minutes.
    #    The login must run on the very session object we then use for
    #    /backend-api calls, otherwise its cookies live in another jar.
    if session is None:
        session = ProtocolSession(
            proxy=proxy,
            timeout=timeout,
            locale=locale,
            user_agent=user_agent,
            sentinel_sv=sentinel_sv,
            log=emit,
        )
    ps = session
    if login_result is None:
        stage("协议登录")
        try:
            login_result = login_with_password(
                email=email,
                password=password,
                totp_secret=totp_secret,
                proxy=proxy,
                timeout=timeout,
                locale=locale,
                user_agent=user_agent,
                sentinel_sv=sentinel_sv,
                stage_cb=stage_cb,
                log=emit,
                session=ps,
            )
        except Exception as exc:
            outcome.error = str(exc)
            outcome.error_code = str(getattr(exc, "code", "") or "login_failed")
            outcome.elapsed_seconds = time.time() - started
            return outcome

    access_token = str(login_result.session.get("accessToken") or "")
    outcome.session_payload = login_result.session
    outcome.session_token = str(login_result.session_token or "")
    outcome.plan = {
        "planType": (login_result.session.get("account") or {}).get("planType", ""),
    }

    client = BackendClient(ps, access_token, log=emit)

    # 2. Window guard before touching anything.
    try:
        age = check_pwd_auth_window(access_token)
        emit(f"凭证时效 {age}s / {180}s")
    except OpsError as exc:
        outcome.error = str(exc)
        outcome.error_code = exc.code
        outcome.elapsed_seconds = time.time() - started
        return outcome

    # 3. Plan check.
    stage("校验套餐")
    try:
        plan = client.plan()
        outcome.plan.update(plan)
        emit(
            f"套餐={plan.get('primary_plan')} plus={plan.get('has_active_plus')} "
            f"(accounts={plan.get('accounts_checked')})"
        )
    except OpsError as exc:
        emit(f"套餐检查失败，继续换绑: {exc.code}")

    if require_plus and not outcome.plan.get("has_active_plus"):
        outcome.skipped = "not_plus"
        emit("非 Plus 账号，跳过换绑")
        if logout_all and not keep_session:
            stage("全设备登出")
            try:
                outcome.logged_out_devices = logout_all_devices(client, log=emit)
            except OpsError as exc:
                emit(f"登出失败: {exc.code}")
        outcome.ok = True
        outcome.elapsed_seconds = time.time() - started
        return outcome

    # 4. Atomic 2FA rebind.
    stage("换绑 2FA")
    try:
        result = rebind_totp(
            client,
            log=emit,
            on_enrolled=on_enrolled,
            on_activated=on_activated,
        )
        outcome.old_factor_ids = result.old_factor_ids
        outcome.new_secret = result.new_secret
        outcome.rebind_ok = True
        outcome.verified_via_mfa_info = result.verified_via_mfa_info
    except RebindPendingActivation as exc:
        # A new secret exists but activation is unconfirmed: never discard it,
        # never log the account out — the caller must surface it for retry.
        outcome.new_secret = exc.secret
        outcome.error = str(exc)
        outcome.error_code = exc.code
        outcome.elapsed_seconds = time.time() - started
        emit("新秘钥已生成但未确认激活，保留会话等待重试")
        return outcome
    except OpsError as exc:
        outcome.error = str(exc)
        outcome.error_code = exc.code
        outcome.elapsed_seconds = time.time() - started
        return outcome

    # 5. Conversation wipe.
    if clear_chats:
        stage("清理对话")
        try:
            outcome.conversations_cleared = clear_conversations(client, log=emit)
        except OpsError as exc:
            emit(f"清理对话失败: {exc.code}")

    # 6. Log out every device last — this invalidates the session we hold.
    if logout_all and not keep_session:
        stage("全设备登出")
        try:
            outcome.logged_out_devices = logout_all_devices(client, log=emit)
        except OpsError as exc:
            emit(f"全设备登出失败: {exc.code}")

    outcome.ok = True
    outcome.steps = steps
    outcome.elapsed_seconds = time.time() - started
    return outcome


class RebindBatchRunner:
    """Concurrent batch runner for pure-protocol 2FA rebinding."""

    def __init__(self, store: Any, settings: Any, proxy_router: Any, scheduler: Any = None) -> None:
        import threading

        self.store = store
        self.settings = settings
        self.proxy_router = proxy_router
        self.scheduler = scheduler
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self._pending_items: list[tuple[dict[str, Any], int | None, bool, bool, bool, bool, bool]] = []
        self._queued_ids: set[str] = set()
        self._state: dict[str, Any] = {
            "active": False,
            "status": "idle",
            "total": 0,
            "completed": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "concurrency": 3,
            "message": "",
        }

    def overview(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def stop(self) -> dict[str, Any]:
        self._cancel.set()
        with self._lock:
            if self._state["active"]:
                self._state["message"] = "正在停止批量换绑..."
            return dict(self._state)

    def start(
        self,
        *,
        account_ids: list[str] | None = None,
        scope: str = "unrebound",
        only_unrebound: bool = True,
        concurrency: int = 3,
        retry_limit: int | None = None,
        clear_chats: bool = True,
        logout_all: bool = True,
        require_plus: bool = False,
        keep_session: bool = False,
        append: bool = False,
    ) -> dict[str, Any]:
        import threading

        with self._lock:
            if self._state["active"] and not append:
                raise RuntimeError("已有批量换绑 2FA 任务正在运行中")

        fill_missing = scope in {"stage_prep", "stage_failed"}
        if account_ids:
            want = {str(x) for x in account_ids if str(x).strip()}
            all_rows = self.store.list_accounts(status_filter="all", include_secrets=True)
            targets = [r for r in all_rows if r["id"] in want]
            if only_unrebound and not fill_missing:
                targets = [r for r in targets if not r.get("rebound_at")]
        else:
            allowed_scopes = {"unrebound", "stage_prep", "stage_failed", "all", "pending", "failed", "success"}
            flt = scope if scope in allowed_scopes else "unrebound"
            targets = self.store.list_accounts(status_filter=flt, include_secrets=True)
            if only_unrebound and flt not in {"unrebound", "stage_prep", "stage_failed"}:
                targets = [r for r in targets if not r.get("rebound_at")]

        if not targets:
            raise ValueError("没有需要换绑 2FA 的账号（所选账号均已换绑或列表为空）")

        workers = max(1, min(10, int(concurrency or 3)))
        with self._lock:
            if self._state["active"]:
                if not append:
                    raise RuntimeError("已有批量换绑 2FA 任务正在运行中")
                new_targets = [acc for acc in targets if acc["id"] not in self._queued_ids]
                if not new_targets:
                    raise ValueError("目标账号已在当前换绑队列中")
                for acc in new_targets:
                    self._pending_items.append(
                        (acc, retry_limit, clear_chats, logout_all, require_plus, keep_session, only_unrebound)
                    )
                    self._queued_ids.add(acc["id"])
                    self.store.update_status(acc["id"], status="queued", stage="排队中", message="已追加至当前换绑队列")
                self._state["total"] += len(new_targets)
                snap = dict(self._state)
                snap["appended"] = len(new_targets)
                self.store._bump()
                return snap

            self._cancel.clear()
            self._pending_items = [
                (acc, retry_limit, clear_chats, logout_all, require_plus, keep_session, only_unrebound)
                for acc in targets
            ]
            self._queued_ids = {acc["id"] for acc in targets}
            self._state = {
                "active": True,
                "status": "running",
                "total": len(targets),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "skipped": 0,
                "concurrency": workers,
                "message": f"并发 {workers} 路换绑 2FA 中...",
            }
            snap = dict(self._state)

        t = threading.Thread(
            target=self._run_loop,
            args=(workers,),
            daemon=True,
        )
        self._thread = t
        t.start()
        return snap

    def _run_one(
        self,
        acc: dict[str, Any],
        retry_limit_override: int | None,
        clear_chats: bool,
        logout_all: bool,
        require_plus: bool,
        keep_session: bool,
        only_unrebound: bool = True,
    ) -> str:
        if self._cancel.is_set():
            return "skipped"
        with self.store.try_lock_account(acc["id"]) as locked:
            if not locked:
                self.store.append_log(acc["id"], "[换绑2FA] 该账号正在被其他任务操作，跳过防冲突", level="WARNING")
                return "skipped"
            return self._run_one_locked(
                acc,
                retry_limit_override,
                clear_chats,
                logout_all,
                require_plus,
                keep_session,
                only_unrebound,
            )

    def _run_one_locked(
        self,
        acc: dict[str, Any],
        retry_limit_override: int | None,
        clear_chats: bool,
        logout_all: bool,
        require_plus: bool,
        keep_session: bool,
        only_unrebound: bool = True,
    ) -> str:
        if self._cancel.is_set():
            return "skipped"
        aid = acc["id"]
        email = acc["email"]
        password = str(acc.get("password") or "")
        old_secret = str(acc.get("totp_secret") or "")
        if not (email and password and old_secret):
            self.store.append_log(aid, "缺少账号/密码/2FA 密钥，跳过换绑", level="WARNING")
            return "skipped"

        retry_limit = (
            max(0, min(5, int(retry_limit_override)))
            if retry_limit_override is not None
            else self.settings.get_int("DEFAULT_RETRY_LIMIT", 2, minimum=0, maximum=5)
        )

        # Already rebound -> don't re-rebind 2FA; retry failed/missing session or missing promo check!
        if acc.get("rebound_at") and only_unrebound:
            if (not acc.get("has_session") or acc.get("status") == "failed") and self.scheduler is not None:
                self.store.append_log(aid, "[流水线] 2FA 已换绑，直接补拿/重试 Session 并测半价...")
                ok = bool(self.scheduler._process_account(aid, mode="login", retry_limit=retry_limit, cancel_event=self._cancel))
                return "ok" if ok else "failed"
            if acc.get("has_session") and int(acc.get("promo_eligible", -1)) == -1 and self.scheduler is not None and acc.get("session"):
                self.scheduler._auto_check_promo(aid, acc["session"])
                return "ok"
            return "skipped"
        max_attempts = max(1, retry_limit + 1)
        tried_proxies: list[str] = []
        last_proxy = ""
        outcome: RebindOutcome | None = None

        def _is_retryable_login_failure(out: RebindOutcome) -> bool:
            # Never retry if 2FA has already been modified or generated!
            if out.new_secret or out.old_factor_ids or out.rebind_ok:
                return False
            code = str(out.error_code or "").lower()
            err = str(out.error or "").lower()
            if (
                code
                in {
                    "invalid_credentials",
                    "wrong_password",
                    "totp_invalid",
                    "account_disabled",
                    "cancelled",
                    "mfa_cleared_enroll_failed",
                    "rebind_pending_activation",
                }
                or "incorrect_code" in err
                or "incorrect code" in err
                or "wrong_email_or_password" in err
            ):
                return False
            if any(
                kw in err or kw in code
                for kw in (
                    "cloudflare",
                    "403",
                    "429",
                    "502",
                    "503",
                    "504",
                    "timeout",
                    "timed out",
                    "proxy",
                    "connection",
                    "ssl",
                    "tls",
                    "curl:",
                    "消费回调",
                    "authorize",
                    "reset",
                    "refused",
                )
            ):
                return True
            return False

        for attempt in range(1, max_attempts + 1):
            if self._cancel.is_set():
                return "skipped"
            pool = self.settings.proxy_pool()
            proxy = self.proxy_router.pick(pool, exclude=tried_proxies) if pool else ""
            if proxy:
                tried_proxies.append(proxy)
                last_proxy = proxy

            self.store.update_status(
                aid,
                status="running",
                stage=f"换绑 2FA ({attempt}/{max_attempts})",
                message=f"正在并发执行纯协议换绑 2FA（代理 {proxy or 'direct'}）",
            )
            self.store.append_log(
                aid,
                f"[换绑2FA] 第 {attempt}/{max_attempts} 次尝试 proxy={proxy or 'direct'}",
            )
            persisted_secret = {"saved": False}

            def _append_history(tag: str, sec: str) -> None:
                try:
                    hist_file = self.settings.data_dir / "2fa_change_history.log"
                    hist_file.parent.mkdir(parents=True, exist_ok=True)
                    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                    with hist_file.open("a", encoding="utf-8") as fh:
                        fh.write(
                            f"[{ts}] [{tag}] {email} | {old_secret} -> {sec} "
                            f"| line={email}----{password}----{sec}\n"
                        )
                        fh.flush()
                except Exception:
                    pass

            def _on_enrolled(sec: str) -> None:
                _append_history("CANDIDATE", sec)
                self.store.append_log(aid, f"[换绑2FA] 候选新 2FA 已即时落盘备份: {sec}")

            def _on_activated(sec: str) -> None:
                try:
                    self.store.update_totp_secret(aid, sec, mark_rebound=True)
                    persisted_secret["saved"] = True
                    self.store.append_log(aid, f"[换绑2FA] ✅ 新 2FA 已零延迟写入数据库: {sec}")
                except Exception as exc:
                    self.store.append_log(aid, f"[换绑2FA] 保存新秘钥失败: {exc}", level="ERROR")
                _append_history("CONFIRMED", sec)

            try:
                outcome = rebind_account(
                    email=email,
                    password=password,
                    totp_secret=old_secret,
                    proxy=proxy,
                    timeout=self.settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
                    locale=self.settings.get("BROWSER_LOCALE", ""),
                    user_agent=self.settings.get("FINGERPRINT_UA", ""),
                    sentinel_sv=self.settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
                    clear_chats=clear_chats,
                    logout_all=logout_all,
                    require_plus=require_plus,
                    keep_session=keep_session,
                    stage_cb=lambda st, att=attempt, ma=max_attempts: self.store.update_status(
                        aid, status="running", stage=f"换绑·{st} ({att}/{ma})", message=st
                    ),
                    log=lambda m: self.store.append_log(aid, f"[换绑2FA] {m}"),
                    on_enrolled=_on_enrolled,
                    on_activated=_on_activated,
                )
            except Exception as exc:
                self.store.append_log(aid, f"[换绑2FA] 第 {attempt} 次异常: {type(exc).__name__}: {exc}", level="ERROR")
                if proxy:
                    self.proxy_router.record_failure(proxy, reason=str(exc))
                if attempt < max_attempts and not self._cancel.is_set():
                    self.store.update_status(
                        aid,
                        status="retry_wait",
                        stage=f"切换代理重试 ({attempt}/{max_attempts})",
                        message=f"代理异常，1.5s 后换代理重试: {str(exc)[:80]}",
                    )
                    self._cancel.wait(1.5)
                    continue
                self.store.update_status(aid, status="failed", stage="换绑失败", message=str(exc))
                return "failed"

            if outcome.ok:
                if proxy:
                    self.proxy_router.record_success(proxy)
                break

            if _is_retryable_login_failure(outcome):
                if proxy:
                    self.proxy_router.record_failure(proxy, reason=outcome.error or outcome.error_code)
                    self.store.append_log(
                        aid,
                        f"[换绑2FA] 出口 {proxy} 触发风控/网络失败，已标记冷却: {outcome.error[:120]}",
                        level="WARNING",
                    )
                if attempt < max_attempts and not self._cancel.is_set():
                    self.store.update_status(
                        aid,
                        status="retry_wait",
                        stage=f"换代理重试 ({attempt}/{max_attempts})",
                        message=f"命中 CF/403，1.5s 后自动切换健康代理重试",
                    )
                    self._cancel.wait(1.5)
                    continue
            break

        assert outcome is not None

        if outcome.new_secret and not persisted_secret["saved"]:
            try:
                self.store.update_totp_secret(aid, outcome.new_secret, mark_rebound=bool(outcome.rebind_ok))
                self.store.append_log(aid, f"[换绑2FA] 新 2FA 已落盘: {outcome.new_secret}")
            except Exception as exc:
                self.store.append_log(aid, f"[换绑2FA] 保存新秘钥失败: {exc}", level="ERROR")
            _append_history("CONFIRMED" if outcome.rebind_ok else "PENDING_ACTIVATION", outcome.new_secret)

        plan_info = outcome.plan or {}
        resolved_plan = str(plan_info.get("primary_plan") or plan_info.get("planType") or "").strip().lower()
        if not resolved_plan and plan_info.get("has_active_plus"):
            resolved_plan = "plus"
        active_until = str(plan_info.get("active_until") or "").strip()
        if resolved_plan or active_until:
            try:
                self.store.update_plan_info(aid, plan_type=resolved_plan, plus_active_until=active_until)
            except Exception:
                pass

        if not outcome.ok:
            err_msg = outcome.error or outcome.error_code or "换绑失败"
            self.store.append_log(aid, f"[换绑2FA] 失败 [{outcome.error_code or 'error'}]: {err_msg}", level="ERROR")
            self.store.update_status(aid, status="failed", stage="换绑失败", message=err_msg)
            return "failed"

        if outcome.skipped:
            self.store.update_status(aid, status="pending", stage="已跳过", message=f"换绑跳过: {outcome.skipped}")
            return "skipped"

        did_logout_all = bool(outcome.logged_out_devices > 0 or (logout_all and not keep_session))
        port_tag = f" · :{last_proxy.rsplit(':', 1)[-1]}" if last_proxy and ":" in last_proxy else ""
        elapsed_tag = f"{outcome.elapsed_seconds:.1f}s{port_tag}" if outcome.elapsed_seconds else port_tag.lstrip(" · ")
        if did_logout_all:
            self.store.clear_session(aid, message=f"已全设备登出 ({elapsed_tag})" if elapsed_tag else "已全设备登出")
            if outcome.rebind_ok and outcome.new_secret and self.scheduler is not None and not self._cancel.is_set():
                self.store.append_log(aid, "[换绑2FA] 全设备登出完成，正在用新 2FA 自动重登拿 Session 并测半价资格...")
                self.store.update_status(aid, status="running", stage="新2FA重登", message="正在用新 2FA 重登获取 Session...")
                self._cancel.wait(1.5)
                if not self._cancel.is_set():
                    try:
                        relogin_ok = bool(
                            self.scheduler._process_account(
                                aid,
                                mode="login",
                                retry_limit=retry_limit,
                                cancel_event=self._cancel,
                            )
                        )
                        if relogin_ok:
                            self.store.append_log(aid, "[换绑2FA] ✅ 新 2FA 重登并同步 Session/半价资格全部完成")
                        else:
                            self.store.append_log(
                                aid,
                                "[换绑2FA] 新 2FA 已换绑成功，但自动重登拿 Session 失败（可稍后点「获取」重试）",
                                level="WARNING",
                            )
                    except Exception as exc:
                        self.store.append_log(
                            aid,
                            f"[换绑2FA] 新 2FA 已换绑成功，但自动重登异常: {exc}",
                            level="WARNING",
                        )
        elif outcome.session_payload:
            self.store.save_session(
                aid,
                session_payload=outcome.session_payload,
                session_token=outcome.session_token,
                driver_used="protocol",
                message=f"2FA 已换绑并保留 Session ({elapsed_tag})" if elapsed_tag else "2FA 已换绑并保留 Session",
            )
        else:
            self.store.update_status(aid, status="success", stage="换绑完成", message=f"2FA 换绑成功 ({elapsed_tag})")
        return "ok"

    def _run_item_queued(
        self,
        acc: dict[str, Any],
        retry_limit: int | None,
        clear_chats: bool,
        logout_all: bool,
        require_plus: bool,
        keep_session: bool,
        only_unrebound: bool,
    ) -> str:
        try:
            return self._run_one(acc, retry_limit, clear_chats, logout_all, require_plus, keep_session, only_unrebound)
        finally:
            with self._lock:
                self._queued_ids.discard(acc["id"])

    def _run_loop(self, workers: int) -> None:
        from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

        try:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rebind") as pool:
                futures: set[Any] = set()
                while True:
                    with self._lock:
                        while self._pending_items:
                            item = self._pending_items.pop(0)
                            futures.add(pool.submit(self._run_item_queued, *item))
                        pending_now = set(futures)
                    if not pending_now:
                        with self._lock:
                            if not self._pending_items:
                                break
                        continue
                    done, _ = wait(pending_now, timeout=0.2, return_when=FIRST_COMPLETED)
                    with self._lock:
                        futures.difference_update(done)
                    for fut in done:
                        try:
                            res = fut.result()
                        except Exception:
                            res = "failed"
                        with self._lock:
                            self._state["completed"] += 1
                            if res == "ok":
                                self._state["succeeded"] += 1
                            elif res == "skipped":
                                self._state["skipped"] += 1
                            else:
                                self._state["failed"] += 1
                        self.store._bump()
        finally:
            with self._lock:
                self._pending_items.clear()
                self._queued_ids.clear()
                self._state["active"] = False
                self._state["status"] = "stopped" if self._cancel.is_set() else "done"
                self._state["message"] = (
                    f"批量换绑{'已停止' if self._cancel.is_set() else '完成'}："
                    f"成功 {self._state['succeeded']}，跳过 {self._state['skipped']}，失败 {self._state['failed']}"
                )
            self.store._bump()


