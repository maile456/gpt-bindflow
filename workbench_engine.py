"""End-to-end Pipeline Engine for GPT BindFlow Workbench:
   1. Email Rebind (gpt-bindflow native protocol)
   2. 2FA Rebind + Clear Chats + Logout All (reusing 5020 pure-protocol engine)
   3. Fresh Web Session Fetch (sessionToken + accessToken + planType)
"""
from __future__ import annotations

import json
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from runtime_paths import ensure_fetcher_in_path, resolve_service_env_path  # noqa: E402

ensure_fetcher_in_path()

from backend_runtime import pipeline_ops as bf_pipe  # noqa: E402
from tools import account_pipeline as bf_core  # noqa: E402
from tools.codex_protocol_login import CodeUrlOtpProvider, MailboxRecord  # noqa: E402

from workbench_db import WorkbenchDB  # noqa: E402



def _normalize_target_code_url(raw_url: str, email: str) -> str:
    """Convert SPA share URLs like https://icloud.mida.vip/messages/<email>?token=<tok>
    into their official JSON API endpoint /api/messages?alias_email=<email>&token=<tok>.
    """
    from urllib.parse import urlparse, parse_qs, urlencode, unquote
    url = str(raw_url or "").strip()
    if not url:
        return url
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    if parsed.path.startswith("/messages/") and "token" in qs:
        path_email = unquote(parsed.path[len("/messages/"):].strip("/")) or email
        params = {"alias_email": path_email, "token": qs["token"][0]}
        return f"{parsed.scheme}://{parsed.netloc}/api/messages?{urlencode(params)}"
    return url



class OutlookOtpProvider:
    """Fetch 6-digit OpenAI OTP from Outlook via Microsoft OAuth2 (Graph or IMAP XOAUTH2)."""

    def __init__(
        self,
        *,
        email: str,
        client_id: str,
        refresh_token: str,
        timeout: int = 180,
        interval: float = 3.0,
        log: Any = None,
    ) -> None:
        self.email = str(email or "").strip()
        self.client_id = str(client_id or "").strip()
        self.refresh_token = str(refresh_token or "").strip()
        self.timeout = max(30, int(timeout or 180))
        self.interval = max(1.5, float(interval or 3.0))
        self.log = log or (lambda _m: None)

    def _get_token(self, scope: str) -> str:
        import urllib.request, urllib.parse
        data = urllib.parse.urlencode({
            "client_id": self.client_id,
            "refresh_token": self.refresh_token,
            "grant_type": "refresh_token",
            "scope": scope,
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
            data=data,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.loads(r.read().decode("utf-8"))
            return str(res.get("access_token") or "")

    @staticmethod
    def _extract_otp(subject: str, body: str) -> str:
        import re
        hay = f"{subject}\n{body}"
        if not any(k in hay.lower() for k in ("openai", "chatgpt", "verification", "verify", "code", "验证码")):
            return ""
        # Prefer explicit 6-digit code in subject first
        m = re.search(r"(?<!\d)(\d{6})(?!\d)", subject or "")
        if m:
            return m.group(1)
        clean = re.sub(r"<[^>]+>", " ", body or "")
        m = re.search(r"(?<!\d)(\d{6})(?!\d)", clean)
        return m.group(1) if m else ""

    def _poll_imap(self, access_token: str, after_ts: float | None) -> str:
        import imaplib, email as py_email
        from email.header import decode_header
        from email.utils import parsedate_to_datetime

        auth_str = f"user={self.email}\x01auth=Bearer {access_token}\x01\x01".encode("utf-8")
        conn = imaplib.IMAP4_SSL("outlook.office365.com", 993, timeout=15)
        try:
            conn.authenticate("XOAUTH2", lambda _x: auth_str)
            for folder in ("INBOX", "Junk"):
                try:
                    typ, _ = conn.select(folder, readonly=True)
                    if typ != "OK":
                        continue
                    typ, data = conn.search(None, "ALL")
                    if typ != "OK" or not data or not data[0]:
                        continue
                    msg_ids = data[0].split()[-10:]
                    for mid in reversed(msg_ids):
                        typ, msg_data = conn.fetch(mid, "(RFC822)")
                        if typ != "OK" or not msg_data or not msg_data[0]:
                            continue
                        raw = msg_data[0][1]
                        if not isinstance(raw, (bytes, bytearray)):
                            continue
                        msg = py_email.message_from_bytes(raw)
                        if after_ts:
                            date_hdr = msg.get("Date")
                            if date_hdr:
                                try:
                                    dt = parsedate_to_datetime(date_hdr)
                                    if dt.timestamp() < (after_ts - 60):
                                        continue
                                except Exception:
                                    pass
                        subj_parts = decode_header(msg.get("Subject") or "")
                        subj = "".join(
                            (p.decode(enc or "utf-8", "replace") if isinstance(p, bytes) else str(p))
                            for p, enc in subj_parts
                        )
                        body = ""
                        if msg.is_multipart():
                            for part in msg.walk():
                                ctype = part.get_content_type()
                                if ctype in ("text/plain", "text/html"):
                                    pl = part.get_payload(decode=True)
                                    if pl:
                                        body += pl.decode(part.get_content_charset() or "utf-8", "replace") + "\n"
                        else:
                            pl = msg.get_payload(decode=True)
                            if pl:
                                body = pl.decode(msg.get_content_charset() or "utf-8", "replace")
                        code = self._extract_otp(subj, body)
                        if code:
                            return code
                except Exception:
                    continue
        finally:
            try:
                conn.logout()
            except Exception:
                pass
        return ""

    def _poll_graph(self, access_token: str, after_ts: float | None) -> str:
        import urllib.request
        from datetime import datetime
        req = urllib.request.Request(
            "https://graph.microsoft.com/v1.0/me/messages?$top=10&$orderby=receivedDateTime desc&$select=subject,bodyPreview,body,receivedDateTime",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            items = (json.loads(r.read().decode("utf-8")) or {}).get("value") or []
        for item in items:
            if after_ts:
                rd = item.get("receivedDateTime")
                if rd:
                    try:
                        ts = datetime.fromisoformat(rd.replace("Z", "+00:00")).timestamp()
                        if ts < (after_ts - 60):
                            continue
                    except Exception:
                        pass
            subj = str(item.get("subject") or "")
            body = str((item.get("body") or {}).get("content") or item.get("bodyPreview") or "")
            code = self._extract_otp(subj, body)
            if code:
                return code
        return ""

    def __call__(self, email: str, after_ts: float | None = None, **_: Any) -> str:
        mode = ""
        token = ""
        for cand_mode, scope in (
            ("imap", "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"),
            ("graph", "https://graph.microsoft.com/Mail.Read offline_access"),
        ):
            try:
                token = self._get_token(scope)
                if token:
                    mode = cand_mode
                    break
            except Exception:
                continue
        if not token:
            raise RuntimeError("Outlook OAuth2 获取 access_token 失败（请检查 client_id / refresh_token）")
        self.log(f"[Step1] Outlook OAuth2 ({mode.upper()}) 鉴权成功，开始轮询 {self.email} 验证码…")
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                code = self._poll_imap(token, after_ts) if mode == "imap" else self._poll_graph(token, after_ts)
                if code:
                    self.log(f"[Step1] Outlook ({mode.upper()}) 已收到 6 位验证码")
                    return code
            except Exception as exc:
                self.log(f"[Step1] Outlook 轮询重试: {type(exc).__name__}")
            time.sleep(self.interval)
        raise TimeoutError(f"Outlook 等待验证码超时 ({self.timeout}s)")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()




def _session_data_from_stored(acc: dict[str, Any], cfg: dict[str, Any]) -> dict[str, str] | None:
    """Build bf_core.run_change_email session_data directly from an existing stored Session
    so accounts that already have a valid Session skip fresh password+2FA login (and avoid
    triggering post-2FA email_otp_verification)."""
    import base64
    import uuid

    sp: dict[str, Any] = {}
    if acc.get("session_json"):
        try:
            parsed = json.loads(acc["session_json"])
            if isinstance(parsed, dict):
                sp = parsed
        except Exception:
            sp = {}

    at = str(acc.get("access_token") or sp.get("accessToken") or "").strip()
    st = str(acc.get("session_token") or sp.get("sessionToken") or "").strip()
    if not at:
        return None

    acc_id = str((sp.get("account") or {}).get("id") or "").strip()
    dev_id = str((sp.get("statsigContext") or {}).get("deviceId") or "").strip()
    sess_id = ""
    if "." in at:
        try:
            parts = at.split(".")
            pad = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(pad).decode("utf-8", "replace"))
            # Skip if JWT accessToken is already expired
            exp = claims.get("exp")
            if isinstance(exp, (int, float)) and exp < time.time() + 60:
                return None
            sess_id = str(claims.get("session_id") or claims.get("sid") or "").strip()
            if not acc_id:
                auth_c = claims.get("https://api.openai.com/auth") or {}
                acc_id = str(auth_c.get("chatgpt_account_id") or "").strip()
        except Exception:
            pass
    if not dev_id:
        dev_id = str(uuid.uuid4())
    if not sess_id:
        sess_id = str(uuid.uuid4())

    cookie_parts = []
    if st:
        cookie_parts.append(f"__Secure-next-auth.session-token={st}")
    if dev_id:
        cookie_parts.append(f"oai-did={dev_id}")

    out = {
        "email": str(acc.get("current_email") or ""),
        "access_token": at,
        "session_token": st,
        "cookie": "; ".join(cookie_parts),
        "account_id": acc_id,
        "device_id": dev_id,
        "session_id": sess_id,
        "user_agent": str(cfg.get("user_agent") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    }
    if bf_core.validate_session(out):
        return None
    return out


def _login_for_change_email(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str,
    timeout: int,
    cfg: dict[str, Any],
    log: Any = None,
) -> dict[str, str]:
    """Use 5020's pure-protocol login (auto-switches from email_otp_verification
    to password + TOTP channel) to build the exact session_data dict required by
    bf_core.run_change_email."""
    import base64
    import uuid
    from src.protocol_login import ProtocolSession, login_with_password

    ps = ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=str(cfg.get("browser_locale") or ""),
        user_agent=str(cfg.get("user_agent") or ""),
    )
    res = login_with_password(
        email=email,
        password=password,
        totp_secret=totp_secret,
        proxy=proxy,
        timeout=timeout,
        locale=str(cfg.get("browser_locale") or ""),
        user_agent=str(cfg.get("user_agent") or ""),
        sentinel_sv=str(cfg.get("sentinel_sv") or "20260219f9f6"),
        max_pow_attempts=int(cfg.get("max_pow_attempts") or 500000),
        log=lambda m: log(f"[Login] {m}") if log else None,
        session=ps,
    )
    sp = res.session if isinstance(res.session, dict) else {}
    at = str(sp.get("accessToken") or "").strip()
    st = str(res.session_token or sp.get("sessionToken") or "").strip()
    acc_id = str((sp.get("account") or {}).get("id") or "").strip()
    dev_id = str((sp.get("statsigContext") or {}).get("deviceId") or getattr(ps, "device_id", "") or uuid.uuid4()).strip()

    # Extract session_id from JWT accessToken payload if available
    sess_id = ""
    if at and "." in at:
        try:
            parts = at.split(".")
            pad = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(pad).decode("utf-8", "replace"))
            sess_id = str(claims.get("session_id") or claims.get("sid") or "").strip()
            if not acc_id:
                auth_c = claims.get("https://api.openai.com/auth") or {}
                acc_id = str(auth_c.get("chatgpt_account_id") or "").strip()
        except Exception:
            pass
    if not sess_id:
        sess_id = str(uuid.uuid4())

    # Build Cookie header from ProtocolSession jar + sessionToken
    cookie_pairs: dict[str, str] = {}
    try:
        for k, v in ps.session.cookies.items():
            if k and v:
                cookie_pairs[str(k)] = str(v)
    except Exception:
        pass
    if st:
        cookie_pairs.setdefault("__Secure-next-auth.session-token", st)
    if dev_id:
        cookie_pairs.setdefault("oai-did", dev_id)
    cookie_str = "; ".join(f"{k}={v}" for k, v in cookie_pairs.items())

    out = {
        "email": email,
        "access_token": at,
        "session_token": st,
        "cookie": cookie_str,
        "account_id": acc_id,
        "device_id": dev_id,
        "session_id": sess_id,
        "user_agent": str(getattr(ps, "user_agent", "") or cfg.get("user_agent") or ""),
        "_raw_session": sp,
    }
    missing = bf_core.validate_session(out)
    if missing:
        raise RuntimeError(f"协议登录成功但会话字段缺失: {', '.join(missing)}")
    return out



def parse_all_promo_campaigns(payload: Any) -> dict[str, Any]:
    """Parse OpenAI /backend-api/accounts/check response for ALL eligible promo
    campaigns (Plus, Go, Pro, Pro Lite, Team, Business, free trials, discounts, etc.)."""
    accounts = (payload or {}).get("accounts") if isinstance(payload, dict) else None
    if not isinstance(accounts, dict):
        raise RuntimeError("OpenAI 账号检查响应缺少 accounts 字段")
    item = accounts.get("default")
    if not isinstance(item, dict):
        item = next((v for k, v in accounts.items() if k != "default" and isinstance(v, dict)), None)
    if not isinstance(item, dict):
        raise RuntimeError("OpenAI 账号检查响应缺少默认账号条目")

    account = item.get("account") or {}
    entitlement = item.get("entitlement") or {}
    raw_campaigns = item.get("eligible_promo_campaigns") or {}
    if not isinstance(raw_campaigns, dict):
        raw_campaigns = {}

    plan_type = str(account.get("plan_type") or "").strip().lower()
    sub_plan = str(entitlement.get("subscription_plan") or "").strip().lower()
    expires_at = str(entitlement.get("expires_at") or "").strip()
    is_free = plan_type == "free" or sub_plan == "chatgptfreeplan"

    plan_names = {
        "plus": "Plus",
        "go": "Go",
        "pro": "Pro",
        "pro_lite": "Pro Lite",
        "team": "Team",
        "business": "Business",
    }

    promos: list[dict[str, Any]] = []
    for raw_key, raw_val in raw_campaigns.items():
        if not raw_val:
            continue
        entries = raw_val if isinstance(raw_val, list) else [raw_val]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            pkey = str(raw_key).strip().lower()
            pname = plan_names.get(pkey, str(raw_key).strip().upper())
            cid = str(entry.get("id") or entry.get("campaign_id") or "").strip()
            meta = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
            disc = meta.get("discount") if isinstance(meta.get("discount"), dict) else {}
            if not disc and isinstance(entry.get("discount"), dict):
                disc = entry.get("discount")

            pct = 0.0
            try:
                pct = float(disc.get("percentage") or disc.get("percent_off") or meta.get("discount_percentage") or 0.0)
            except Exception:
                pct = 0.0

            amt_off = 0.0
            try:
                amt_off = float(disc.get("amount_off") or disc.get("amount") or 0.0)
            except Exception:
                amt_off = 0.0
            currency = str(disc.get("currency") or meta.get("currency") or "").upper()

            trial_days = 0
            try:
                trial_days = int(meta.get("trial_days") or entry.get("trial_days") or disc.get("trial_days") or 0)
            except Exception:
                trial_days = 0

            dur_months = 0
            try:
                dur_months = int(disc.get("duration_in_months") or meta.get("duration_in_months") or meta.get("months") or 0)
            except Exception:
                dur_months = 0

            offer_type = str(entry.get("type") or meta.get("type") or disc.get("type") or "").strip().lower()
            raw_text = json.dumps(entry, ensure_ascii=False).lower()
            is_free_trial = (
                pct >= 99.9
                or trial_days > 0
                or "free_trial" in raw_text
                or "trial" in offer_type
                or "free" in offer_type
            )

            if is_free_trial:
                desc = f"免费试用{trial_days}天" if trial_days > 0 else ("首月免费" if dur_months == 1 else "免费试用")
            elif pct > 0:
                pct_s = f"{pct:g}%OFF"
                desc = f"{pct_s}×{dur_months}月" if dur_months > 1 else pct_s
            elif amt_off > 0:
                cur_sym = "$" if currency in ("", "USD") else f"{currency} "
                desc = f"立减{cur_sym}{amt_off:g}"
            else:
                desc = "专属优惠"

            promos.append({
                "plan": pkey,
                "plan_name": pname,
                "label": f"{pname} {desc}",
                "campaign_id": cid,
                "discount_pct": pct,
                "amount_off": amt_off,
                "currency": currency,
                "trial_days": trial_days,
                "duration_months": dur_months,
                "is_free_trial": is_free_trial,
            })

    summary = " / ".join(p["label"] for p in promos) if promos else ("无优惠" if is_free else f"当前 {(plan_type or sub_plan or 'paid').upper()}")
    return {
        "ok": True,
        "plan_type": plan_type or ("free" if is_free else sub_plan),
        "is_free": is_free,
        "expires_at": expires_at,
        "promos": promos,
        "summary": summary,
    }


class PipelineWorkbenchEngine:
    def __init__(self, db: WorkbenchDB) -> None:
        self.db = db
        self._lock = threading.RLock()
        self._running = False
        self._stop_event = threading.Event()
        self._mode = ""
        self._total = 0
        self._done = 0
        self._ok = 0
        self._fail = 0
        self._pipe_conc = 3
        self._pipe_queue: deque[tuple[str, str, str]] = deque()
        self._pipe_queued_set: set[str] = set()
        self._pipe_active: set[str] = set()
        self._proxy_idx = 0
        self._bad_proxies: dict[str, float] = {}
        self._recharge_lock = threading.RLock()
        self._recharge_stop = threading.Event()
        self._recharge_running = False
        self._recharge_total = 0
        self._recharge_done = 0
        self._recharge_ok = 0
        self._recharge_fail = 0
        self._recharge_conc = 2
        self._recharge_queue: deque[str] = deque()
        self._recharge_queued_set: set[str] = set()
        self._recharge_active: set[str] = set()
        self._recharge_ok_goal: int = 0
        self._recharge_reserve_pool: deque[str] = deque()
        self._recharge_reserve_set: set[str] = set()
        self._recharge_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None
        self._cd_watcher_thread = threading.Thread(target=self._cooldown_watcher_loop, name="wb-cooldown-watcher", daemon=True)
        self._cd_watcher_thread.start()

    def _cooldown_watcher_loop(self) -> None:
        import re as _re
        from datetime import datetime as _dt, timezone as _tz
        while True:
            time.sleep(20)
            try:
                cfg = self.db.get_settings()
                if not cfg.get("auto_rebind_after_cooldown"):
                    continue
                now_ms = int(time.time() * 1000)
                ready: list[tuple[int, str, bool]] = []
                for a in self.db.list_accounts():
                    if str(a.get("status") or "").lower() != "failed":
                        continue
                    aid = str(a.get("id") or "").strip()
                    if not aid:
                        continue
                    with self._lock:
                        if aid in self._pipe_active or aid in self._pipe_queued_set:
                            continue
                    msg = str(a.get("message") or "")
                    if not ("暂缓 24 小时" in msg or ("24 小时" in msg and "电子邮箱" in msg)):
                        continue
                    unlock_ms = None
                    m = _re.search(r"param['\"]?\s*[:=]\s*['\"]?(\d{13})", msg)
                    if m:
                        try:
                            unlock_ms = int(m.group(1))
                        except Exception:
                            unlock_ms = None
                    if not unlock_ms:
                        upd = str(a.get("updated_at") or "").strip()
                        if upd:
                            try:
                                dt = _dt.fromisoformat(upd.replace("Z", "+00:00"))
                                if dt.tzinfo is None:
                                    dt = dt.replace(tzinfo=_tz.utc)
                                unlock_ms = int((dt.timestamp() + 86400) * 1000)
                            except Exception:
                                unlock_ms = None
                    if unlock_ms and (unlock_ms + 5000) <= now_ms:
                        needs_mb = not bool(str(a.get("target_email") or "").strip()) and not bool(int(a.get("email_rebound") or 0))
                        ready.append((unlock_ms, aid, needs_mb))
                if not ready:
                    continue
                ready.sort(key=lambda x: x[0])

                avail_mb = 0
                try:
                    with self.db._lock:
                        conn = self.db._connect()
                        try:
                            avail_mb = int(conn.execute("SELECT COUNT(*) FROM target_mailboxes WHERE status='available'").fetchone()[0])
                        finally:
                            conn.close()
                except Exception:
                    avail_mb = 0

                with self._lock:
                    inflight_ids = list(self._pipe_active | self._pipe_queued_set)
                for iid in inflight_ids:
                    ia = self.db.get_account(iid)
                    if ia and not str(ia.get("target_email") or "").strip() and not int(ia.get("email_rebound") or 0):
                        avail_mb = max(0, avail_mb - 1)

                selected_ids: list[str] = []
                for _ums, aid, needs_mb in ready:
                    if needs_mb:
                        if avail_mb <= 0:
                            continue
                        avail_mb -= 1
                    selected_ids.append(aid)

                if not selected_ids:
                    continue
                try:
                    self.start(selected_ids, mode="full", target_pool="auto")
                    for aid in selected_ids:
                        try:
                            self.db.append_log(aid, "[自动换绑] 24h 冷却倒计时已结束，已自动加入换绑流水线")
                        except Exception:
                            pass
                except Exception:
                    pass
            except Exception:
                pass

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "mode": self._mode,
                "total": self._total,
                "done": self._done,
                "ok": self._ok,
                "fail": self._fail,
                "queued": len(self._pipe_queue),
                "active": len(self._pipe_active),
                "concurrency": self._pipe_conc,
                "queued_ids": [item[0] for item in list(self._pipe_queue)[:50]],
                "stop_requested": self._stop_event.is_set(),
            }

    def clear_queue(self) -> dict[str, Any]:
        with self._lock:
            pending = list(self._pipe_queue)
            self._pipe_queue.clear()
            self._pipe_queued_set.clear()
            self._total = max(self._done + len(self._pipe_active), self._total - len(pending))
        for aid, mode, _pool in pending:
            if mode == "probe_only":
                continue
            try:
                self.db.update_account(aid, status="pending", stage="已移出队列", message="已从加工队列移除")
                self.db.append_log(aid, "[队列] 已从加工队列移除")
            except Exception:
                pass
        return self.status()

    def _mark_proxy_bad(self, proxy: str, cooldown_sec: float = 180.0) -> None:
        if not proxy:
            return
        with self._lock:
            self._bad_proxies[proxy] = time.monotonic() + float(cooldown_sec)

    def _next_proxy(self, pool: list[str], exclude: set[str] | None = None) -> str:
        if not pool:
            return ""
        now = time.monotonic()
        excl = exclude or set()
        with self._lock:
            n = len(pool)
            # First pass: pick a healthy proxy not in exclude and not in cooldown
            for _ in range(n):
                p = pool[self._proxy_idx % n]
                self._proxy_idx += 1
                exp = self._bad_proxies.get(p, 0.0)
                if exp <= now and p not in excl:
                    self._bad_proxies.pop(p, None)
                    return p
            # Second pass: any non-excluded proxy with earliest cooldown expiry
            candidates = [p for p in pool if p not in excl] or list(pool)
            candidates.sort(key=lambda x: self._bad_proxies.get(x, 0.0))
            return candidates[0]

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        try:
            if self.db.get_settings().get("auto_rebind_after_cooldown"):
                self.db.save_settings({"auto_rebind_after_cooldown": False})
        except Exception:
            pass
        with self._lock:
            pending = list(self._pipe_queue)
            self._pipe_queue.clear()
            self._pipe_queued_set.clear()
            self._total = max(self._done + len(self._pipe_active), self._total - len(pending))
        for aid, mode, _pool in pending:
            if mode == "probe_only":
                continue
            try:
                self.db.update_account(aid, status="pending", stage="已停止", message="队列已手动停止")
            except Exception:
                pass
        return self.status()

    def start(self, account_ids: list[str], *, mode: str = "full", concurrency: int | None = None, target_pool: str = "auto") -> dict[str, Any]:
        if mode not in {"full", "email_only", "totp_only", "session_only", "probe_only"}:
            raise ValueError(f"不支持的执行模式: {mode}")
        with self._lock:
            raw_ids = [str(aid).strip() for aid in account_ids if str(aid).strip()]
            dedup_ids: list[str] = []
            seen_new: set[str] = set()
            for aid in raw_ids:
                if aid in seen_new or aid in self._pipe_active or aid in self._pipe_queued_set:
                    continue
                if not self.db.get_account(aid):
                    continue
                seen_new.add(aid)
                dedup_ids.append(aid)
            if not dedup_ids:
                if self._running and raw_ids:
                    raise RuntimeError("所选账号已在加工队列中执行/排队，无需重复追加")
                raise ValueError("没有可执行的账号")

            cfg = self.db.get_settings()
            if concurrency is not None and int(concurrency) > 0:
                self._pipe_conc = max(1, min(20, int(concurrency)))
            elif not self._running:
                self._pipe_conc = max(1, min(20, int(cfg.get("concurrency") or 3)))

            was_running = self._running
            if not was_running:
                self._running = True
                self._stop_event.clear()
                self._mode = mode
                self._total = 0
                self._done = 0
                self._ok = 0
                self._fail = 0
                self._pipe_queue.clear()
                self._pipe_queued_set.clear()
            elif self._mode != mode:
                self._mode = "mixed"

            for aid in dedup_ids:
                self._pipe_queue.append((aid, mode, target_pool))
                self._pipe_queued_set.add(aid)
            self._total += len(dedup_ids)
            queued_now = len(self._pipe_queue)
            active_now = len(self._pipe_active)
            conc_now = self._pipe_conc

        _init_total = 4 if mode == "full" else (2 if mode == "email_only" else 1)
        for aid in dedup_ids:
            try:
                if mode != "probe_only":
                    self.db.update_account(aid, status="running", stage=f"0/{_init_total} 排队中", message="已加入加工队列，等待执行…")
                self.db.append_log(
                    aid,
                    f"[队列:{mode}] {'已追加进队列' if was_running else '已加入加工队列'}（排队 {queued_now} · 执行中 {active_now} · 并发 {conc_now}）",
                )
            except Exception:
                pass

        if not was_running:
            t = threading.Thread(
                target=self._run_queue_loop,
                name="bindflow-wb-queue",
                daemon=True,
            )
            with self._lock:
                self._worker_thread = t
            t.start()

        st = self.status()
        st["appended"] = len(dedup_ids)
        st["was_running"] = was_running
        return st

    def _run_queue_loop(self) -> None:
        in_flight: list[threading.Thread] = []
        try:
            while True:
                in_flight = [t for t in in_flight if t.is_alive()]
                if self._stop_event.is_set():
                    if not in_flight:
                        break
                    time.sleep(0.25)
                    continue
                next_items: list[tuple[str, str, str]] = []
                with self._lock:
                    slots = max(1, min(20, int(self._pipe_conc or 3))) - len(in_flight)
                    while slots > 0 and self._pipe_queue:
                        item = self._pipe_queue.popleft()
                        self._pipe_queued_set.discard(item[0])
                        self._pipe_active.add(item[0])
                        next_items.append(item)
                        slots -= 1
                    if not next_items and not in_flight and not self._pipe_queue:
                        break
                if next_items:
                    cfg = self.db.get_settings()
                    for aid, mode, target_pool in next_items:
                        wt = threading.Thread(
                            target=self._run_one_guarded,
                            args=(aid, mode, cfg, target_pool),
                            name=f"wb-pipe-{aid[:6]}",
                            daemon=True,
                        )
                        in_flight.append(wt)
                        wt.start()
                time.sleep(0.2)
        finally:
            with self._lock:
                self._running = False
                self._pipe_active.clear()
                self._pipe_queued_set.clear()

    def _run_one_guarded(self, account_id: str, mode: str, cfg: dict[str, Any], target_pool: str = "auto") -> None:
        try:
            self._run_one(account_id, mode, cfg, target_pool)
        finally:
            with self._lock:
                self._pipe_active.discard(account_id)

    def _run_one(self, account_id: str, mode: str, cfg: dict[str, Any], target_pool: str = "auto") -> None:
        if mode == "probe_only":
            if self._stop_event.is_set():
                with self._lock:
                    self._done += 1
                return
            try:
                res = self.probe_account_promos(account_id)
                if res.get("ok"):
                    with self._lock:
                        self._ok += 1
                        self._done += 1
                else:
                    with self._lock:
                        self._fail += 1
                        self._done += 1
            except Exception as exc:
                self.db.append_log(account_id, f"[优惠探测] ❌ 失败：{str(exc)[:200]}")
                with self._lock:
                    self._fail += 1
                    self._done += 1
            return
        if self._stop_event.is_set():
            self.db.update_account(account_id, status="pending", stage="已停止", message="用户手动停止")
            with self._lock:
                self._done += 1
            return

        acc = self.db.get_account(account_id)
        if not acc:
            with self._lock:
                self._done += 1
            return

        proxies = list(cfg.get("proxy_pool") or [])
        proxy = self._next_proxy(proxies)
        otp_timeout = int(cfg.get("otp_timeout") or 180)
        poll_interval = int(cfg.get("poll_interval") or 3)
        req_timeout = int(cfg.get("request_timeout") or 45)
        clear_chats = bool(cfg.get("clear_chats", True))
        logout_all = bool(cfg.get("logout_all", True))

        def log(msg: str) -> None:
            self.db.append_log(account_id, str(msg)[:300])

        def _is_proxy_net_err(msg: str) -> bool:
            low = str(msg or "").lower()
            return any(k in low for k in (
                "http 403", "403", "cloudflare", "安全校验拦截",
                "ssl_connect", "ssl_error", "connection closed", "connection reset",
                "timed out", "timeout", "proxy", "curl:", "remote disconnected",
                "eof", "empty reply", "could not connect", "failed to perform",
                "网络/代理请求失败",
            ))

        def _login_with_proxy_retry(stage_tag: str) -> dict[str, Any]:
            nonlocal proxy
            last_exc: Exception | None = None
            max_tries = max(3, min(5, len(proxies) or 3))
            tried: set[str] = set()
            for attempt in range(max_tries):
                if self._stop_event.is_set():
                    raise RuntimeError("用户手动停止")
                if proxy:
                    tried.add(proxy)
                try:
                    return _login_for_change_email(
                        email=acc["current_email"],
                        password=acc["password"],
                        totp_secret=acc["totp_secret"],
                        proxy=proxy,
                        timeout=req_timeout,
                        cfg=cfg,
                        log=log,
                    )
                except Exception as exc:
                    last_exc = exc
                    if attempt < max_tries - 1 and _is_proxy_net_err(str(exc)):
                        self._mark_proxy_bad(proxy)
                        next_p = self._next_proxy(proxies, exclude=tried)
                        if next_p:
                            proxy = next_p
                        log(f"[{stage_tag}] ⚠ 遇代理/CF 403 异常，拉黑原代理 3 分钟并切换({proxy or 'direct'})重试 ({attempt + 2}/{max_tries}): {str(exc)[:120]}")
                        time.sleep(1.5)
                        continue
                    raise
            raise last_exc or RuntimeError("协议登录失败")

        pipe_total = 4 if mode == "full" else (2 if mode == "email_only" else 1)
        cur_step = f"0/{pipe_total}"
        log(f"=== 开始执行模式={mode} proxy={proxy or 'direct'} ===")

        try:
            # -----------------------------------------------------------------
            # STEP 1: EMAIL REBIND
            # -----------------------------------------------------------------
            if mode in {"full", "email_only"}:
                if int(acc.get("email_rebound") or 0) == 1 and mode == "full":
                    log("邮箱已换绑，跳过换绑邮箱步骤")
                else:
                    tgt_email = str(acc.get("target_email") or "").strip()
                    tgt_url = str(acc.get("target_code_url") or "").strip()
                    want_pool = str(target_pool or "auto").strip().lower()
                    # If user explicitly picked outlook/icloud pool and account has no target yet (or wants that pool), claim one from pool
                    if (not tgt_email or not tgt_url) and want_pool in {"outlook", "icloud", "auto"}:
                        claimed = self.db.claim_target(want_pool, account_id)
                        if claimed:
                            tgt_email = claimed["email"]
                            tgt_url = claimed["code_url"]
                            self.db.update_account(account_id, target_email=tgt_email, target_code_url=tgt_url)
                            log(f"[Step1] 已从 [{claimed['pool']}] 邮箱池自动分配目标邮箱：{tgt_email}")
                    if not tgt_email or not tgt_url:
                        pool_label = {"outlook": "微软 Outlook 池", "icloud": "iCloud 池"}.get(want_pool, "目标邮箱池")
                        raise RuntimeError(f"缺少目标新邮箱（{pool_label}已空，请先在「新邮箱库存池」导入）")
                    cur_step = f"1/{pipe_total}"
                    self.db.update_account(account_id, stage=f"{cur_step} 协议登录源账号", message=f"目标: {tgt_email}")
                    log(f"[Step1] 协议登录源账号 {acc['current_email']} 并换绑至 {tgt_email}")

                    session_data = _session_data_from_stored(acc, cfg)
                    if session_data:
                        log("[Step1] 检测到库中已有有效 Session，优先直接复用（免重登绕开二次邮箱验证）")
                    else:
                        session_data = _login_with_proxy_retry("Step1")
                    if not isinstance(session_data, dict):
                        raise RuntimeError("登录成功但未拿到 Web 会话数据")
                    # Persist fresh Session immediately so even if email change hits 24h cooldown, we keep Session & promos
                    try:
                        if session_data.get("access_token"):
                            sp_obj = session_data.get("_raw_session") if isinstance(session_data.get("_raw_session"), dict) else {}
                            upd_s: dict[str, Any] = {
                                "session_ready": 1,
                                "access_token": str(session_data.get("access_token") or ""),
                                "session_token": str(session_data.get("session_token") or ""),
                            }
                            if sp_obj:
                                upd_s["session_json"] = json.dumps(sp_obj, ensure_ascii=False)
                                upd_s["plan_type"] = str((sp_obj.get("account") or {}).get("planType") or "")
                                upd_s["session_expires"] = str(sp_obj.get("expires") or "")
                            self.db.update_account(account_id, **upd_s)
                            acc = self.db.get_account(account_id) or acc
                            self.probe_account_promos(account_id)
                    except Exception:
                        pass

                    src_rec = MailboxRecord(email=acc["current_email"], code_url="")
                    if tgt_url.startswith("outlook://"):
                        ocfg = json.loads(tgt_url[len("outlook://"):])
                        tgt_rec = MailboxRecord(email=tgt_email, code_url="https://outlook.office365.com")
                        otp_provider = OutlookOtpProvider(
                            email=ocfg.get("email") or tgt_email,
                            client_id=ocfg.get("client_id") or "",
                            refresh_token=ocfg.get("refresh_token") or "",
                            timeout=otp_timeout,
                            interval=poll_interval,
                            log=log,
                        )
                    else:
                        eff_tgt_url = _normalize_target_code_url(tgt_url, tgt_email)
                        if eff_tgt_url != tgt_url:
                            log(f"[Step1] 已自动识别 HME 分享链接并转为 JSON 取码接口")
                        tgt_rec = MailboxRecord(email=tgt_email, code_url=eff_tgt_url)
                        otp_provider = CodeUrlOtpProvider(
                            records=[tgt_rec],
                            timeout=otp_timeout,
                            interval=poll_interval,
                        )

                    def _reauth() -> dict[str, str] | None:
                        log("[Step1] 遇到 401/Recent login required，自动重登刷新会话...")
                        fresh_sd = _login_with_proxy_retry("Step1-Reauth")
                        if isinstance(fresh_sd, dict) and fresh_sd.get("access_token"):
                            try:
                                sp_obj = fresh_sd.get("_raw_session") if isinstance(fresh_sd.get("_raw_session"), dict) else {}
                                upd_r: dict[str, Any] = {
                                    "session_ready": 1,
                                    "access_token": str(fresh_sd.get("access_token") or ""),
                                    "session_token": str(fresh_sd.get("session_token") or ""),
                                }
                                if sp_obj:
                                    upd_r["session_json"] = json.dumps(sp_obj, ensure_ascii=False)
                                    upd_r["plan_type"] = str((sp_obj.get("account") or {}).get("planType") or "")
                                    upd_r["session_expires"] = str(sp_obj.get("expires") or "")
                                self.db.update_account(account_id, **upd_r)
                            except Exception:
                                pass
                        return fresh_sd

                    cur_step = f"2/{pipe_total}"
                    self.db.update_account(account_id, stage=f"{cur_step} 发送新邮箱验证码并校验", message=f"等待 {tgt_email} 收码")
                    ch_res: dict[str, Any] = {}
                    ch_max = max(3, min(5, len(proxies) or 3))
                    ch_tried: set[str] = set()
                    for ch_try in range(ch_max):
                        if proxy:
                            ch_tried.add(proxy)
                        ch_res = bf_core.run_change_email(
                            source=src_rec,
                            replacement=tgt_rec,
                            session_data=session_data,
                            otp_provider=otp_provider,
                            proxy=proxy or None,
                            timeout=req_timeout,
                            reauth_callback=_reauth,
                        )
                        if ch_res.get("ok"):
                            break
                        _r_st = str(ch_res.get("status") or "")
                        _r_info = ch_res.get("response") or {}
                        _r_det = str(_r_info.get("detail") or _r_info.get("message") or "")
                        if ch_try < ch_max - 1 and (_r_st == "exception" or _is_proxy_net_err(_r_det)):
                            self._mark_proxy_bad(proxy)
                            next_p = self._next_proxy(proxies, exclude=ch_tried)
                            if next_p:
                                proxy = next_p
                            log(f"[Step1] ⚠ 换绑请求遇代理/CF 403 异常，拉黑原代理并切换({proxy or 'direct'})重试 ({ch_try + 2}/{ch_max}): {_r_det[:120]}")
                            time.sleep(1.5)
                            continue
                        break
                    if not ch_res.get("ok") and str(ch_res.get("status") or "") == "email_already_linked" and want_pool in {"outlook", "icloud", "auto"}:
                        self.db.mark_target_status(tgt_email, "conflict")
                        log(f"[Step1] 目标邮箱 {tgt_email} 已被占用，自动换池里下一个可用邮箱重试…")
                        claimed2 = self.db.claim_target(want_pool, account_id)
                        if claimed2:
                            tgt_email = claimed2["email"]
                            tgt_url = claimed2["code_url"]
                            self.db.update_account(account_id, target_email=tgt_email, target_code_url=tgt_url)
                            if tgt_url.startswith("outlook://"):
                                oc2 = json.loads(tgt_url[len("outlook://"):])
                                tgt_rec = MailboxRecord(email=tgt_email, code_url="https://outlook.office365.com")
                                otp_provider = OutlookOtpProvider(email=oc2.get("email") or tgt_email, client_id=oc2.get("client_id") or "", refresh_token=oc2.get("refresh_token") or "", timeout=otp_timeout, interval=poll_interval, log=log)
                            else:
                                eff2 = _normalize_target_code_url(tgt_url, tgt_email)
                                tgt_rec = MailboxRecord(email=tgt_email, code_url=eff2)
                                otp_provider = CodeUrlOtpProvider(records=[tgt_rec], timeout=otp_timeout, interval=poll_interval)
                            ch_res = bf_core.run_change_email(source=src_rec, replacement=tgt_rec, session_data=session_data, otp_provider=otp_provider, proxy=proxy or None, timeout=req_timeout, reauth_callback=_reauth)
                    if not ch_res.get("ok"):
                        reason = str(ch_res.get("status") or "change_failed")
                        if reason == "email_already_linked":
                            self.db.mark_target_status(tgt_email, "conflict")
                            self.db.update_account(account_id, target_email="", target_code_url="")
                        else:
                            self.db.mark_target_status(tgt_email, "available")
                        resp_info = ch_res.get("response") or {}
                        detail = resp_info.get("detail") or resp_info.get("message") or ""
                        raise RuntimeError(f"换绑邮箱失败 ({reason}): {detail}".strip(": "))

                    self.db.mark_target_status(tgt_email, "used")
                    self.db.update_account(
                        account_id,
                        current_email=tgt_email,
                        email_rebound=1,
                        rebound_email_at=_now_iso(),
                        message=f"邮箱已换绑 → {tgt_email}",
                    )
                    acc = self.db.get_account(account_id) or acc
                    log(f"[Step1] 邮箱换绑成功！新邮箱={tgt_email}")

            if self._stop_event.is_set():
                raise RuntimeError("用户手动停止")

            # -----------------------------------------------------------------
            # STEP 2: 2FA REBIND + CLEAR CHATS + LOGOUT ALL + FRESH SESSION
            # -----------------------------------------------------------------
            if mode in {"full", "totp_only"}:
                if mode == "full" and not int(acc.get("email_rebound") or 0):
                    raise RuntimeError("流水线模式下必须先完成「换绑邮箱」，才能继续「换 2FA」")
                if int(acc.get("totp_rebound") or 0) == 1 and mode == "full":
                    log("2FA 已换绑，跳过换 2FA 步骤")
                else:
                    from src.rebind import rebind_account  # from 5020

                    cur_step = "3/4" if mode == "full" else "1/1"
                    self.db.update_account(account_id, stage=f"{cur_step} 换绑 2FA + 全登出", message="正在登录并换绑新 TOTP 密钥")
                    log(f"[Step2] 开始换绑 2FA (email={acc['current_email']}, logout_all={logout_all})")
                    old_secret = acc["totp_secret"]

                    def _on_activated(new_sec: str) -> None:
                        self.db.update_account(
                            account_id,
                            old_totp_secret=old_secret,
                            totp_secret=new_sec,
                            totp_rebound=1,
                            rebound_totp_at=_now_iso(),
                        )
                        log("[Step2] 新 2FA 密钥已激活并立即落盘保存")

                    outcome = None
                    tfa_max = max(3, min(5, len(proxies) or 3))
                    tfa_tried: set[str] = set()
                    for tfa_try in range(tfa_max):
                        if self._stop_event.is_set():
                            raise RuntimeError("用户手动停止")
                        if proxy:
                            tfa_tried.add(proxy)
                        outcome = rebind_account(
                            email=acc["current_email"],
                            password=acc["password"],
                            totp_secret=acc["totp_secret"],
                            proxy=proxy,
                            timeout=req_timeout,
                            clear_chats=clear_chats,
                            logout_all=logout_all,
                            require_plus=False,
                            keep_session=True,
                            stage_cb=lambda s, _cs=cur_step: self.db.update_account(account_id, stage=f"{_cs} {s}"),
                            log=lambda m: log(f"[2FA] {m}"),
                            on_activated=_on_activated,
                        )
                        if outcome.ok:
                            break
                        tfa_err = str(outcome.error or outcome.error_code or "")
                        cur_acc_chk = self.db.get_account(account_id) or {}
                        if tfa_try < tfa_max - 1 and not int(cur_acc_chk.get("totp_rebound") or 0) and _is_proxy_net_err(tfa_err):
                            self._mark_proxy_bad(proxy)
                            next_p = self._next_proxy(proxies, exclude=tfa_tried)
                            if next_p:
                                proxy = next_p
                            log(f"[Step2] ⚠ 换 2FA 遇代理/CF 403 异常，拉黑原代理并切换({proxy or 'direct'})重试 ({tfa_try + 2}/{tfa_max}): {tfa_err[:120]}")
                            time.sleep(1.5)
                            continue
                        break
                    if not outcome or not outcome.ok:
                        raise RuntimeError(f"换绑 2FA 失败: {(outcome.error or outcome.error_code) if outcome else 'unknown'}")

                    upd: dict[str, Any] = {
                        "totp_rebound": 1,
                        "rebound_totp_at": _now_iso(),
                    }
                    if outcome.new_secret:
                        upd["old_totp_secret"] = old_secret
                        upd["totp_secret"] = outcome.new_secret
                    if isinstance(outcome.session_payload, dict) and outcome.session_payload:
                        sp = outcome.session_payload
                        upd["session_ready"] = 1
                        upd["session_json"] = json.dumps(sp, ensure_ascii=False)
                        upd["access_token"] = str(sp.get("accessToken") or "")
                        upd["session_token"] = str(outcome.session_token or sp.get("sessionToken") or "")
                        upd["plan_type"] = str((sp.get("account") or {}).get("planType") or "")
                        upd["session_expires"] = str(sp.get("expires") or "")
                    self.db.update_account(account_id, **upd)
                    acc = self.db.get_account(account_id) or acc
                    log(f"[Step2] 2FA 换绑完成！清理对话={outcome.conversations_cleared} 踢出设备={outcome.logged_out_devices}")

            if self._stop_event.is_set():
                raise RuntimeError("用户手动停止")

            # -----------------------------------------------------------------
            # STEP 3: FETCH / ENSURE FRESH WEB SESSION
            # -----------------------------------------------------------------
            need_session = (mode == "session_only") or (mode == "full" and not int(acc.get("session_ready") or 0))
            if need_session:
                from src.protocol_login import login_with_password  # from 5020

                cur_step = "4/4" if mode == "full" else "1/1"
                self.db.update_account(account_id, stage=f"{cur_step} 获取最新 Web Session", message="正在用新凭证拿 Session")
                log(f"[Step3] 获取最新 Web Session (email={acc['current_email']})")
                res = None
                sp = None
                last_sess_err = ""
                s_max = max(3, min(5, len(proxies) or 3))
                s_tried: set[str] = set()
                for s_try in range(s_max):
                    if self._stop_event.is_set():
                        raise RuntimeError("用户手动停止")
                    if proxy:
                        s_tried.add(proxy)
                    try:
                        res = login_with_password(
                            email=acc["current_email"],
                            password=acc["password"],
                            totp_secret=acc["totp_secret"],
                            proxy=proxy,
                            timeout=req_timeout,
                            log=lambda m: log(f"[Session] {m}"),
                        )
                        sp = getattr(res, "session", None)
                        if not isinstance(sp, dict):
                            sp = getattr(res, "session_payload", None)
                        if isinstance(sp, dict) and sp.get("accessToken"):
                            break
                        last_sess_err = str(getattr(res, "error", None) or "no session payload")
                    except Exception as sexc:
                        last_sess_err = str(sexc)
                    if s_try < s_max - 1 and _is_proxy_net_err(last_sess_err):
                        self._mark_proxy_bad(proxy)
                        next_p = self._next_proxy(proxies, exclude=s_tried)
                        if next_p:
                            proxy = next_p
                        log(f"[Step3] ⚠ 获取 Session 遇代理/CF 403 异常，拉黑原代理并切换({proxy or 'direct'})重试 ({s_try + 2}/{s_max}): {last_sess_err[:120]}")
                        time.sleep(1.5)
                        continue
                    break
                if not isinstance(sp, dict) or not sp.get("accessToken"):
                    raise RuntimeError(f"获取 Session 失败: {last_sess_err or 'no session payload'}")
                self.db.update_account(
                    account_id,
                    session_ready=1,
                    session_json=json.dumps(sp, ensure_ascii=False),
                    access_token=str(sp.get("accessToken") or ""),
                    session_token=str(res.session_token or sp.get("sessionToken") or ""),
                    plan_type=str((sp.get("account") or {}).get("planType") or ""),
                    session_expires=str(sp.get("expires") or ""),
                )
                acc = self.db.get_account(account_id) or acc
                log(f"[Step3] 已拿到完整 Web Session (plan={acc.get('plan_type') or '-'})")

            # Final status calculation
            is_complete = bool(
                int(acc.get("email_rebound") or 0)
                and int(acc.get("totp_rebound") or 0)
                and int(acc.get("session_ready") or 0)
            )
            done_stage = "成品就绪" if is_complete else (
                "已换绑邮箱" if mode == "email_only" else (
                    "已换2FA+Session" if mode == "totp_only" else "已拿Session"
                )
            )
            self.db.update_account(
                account_id,
                status="success" if (is_complete or mode != "full") else "partial",
                stage=done_stage,
                message=f"{done_stage} ({acc.get('plan_type') or 'unknown'})",
            )
            log(f"=== 任务完成：{done_stage} ===")
            if is_complete:
                if cfg.get("auto_push_5020"):
                    try:
                        self.push_accounts([account_id], "5020")
                    except Exception as pe:
                        log(f"[自动推5020] 失败: {pe}")
                if cfg.get("auto_push_5015"):
                    try:
                        self.push_accounts([account_id], "5015")
                    except Exception as pe:
                        log(f"[自动推5015] 失败: {pe}")
            with self._lock:
                self._ok += 1
                self._done += 1
        except Exception as exc:
            err = str(exc)[:300]
            log(f"❌ 失败：{err}")
            self.db.update_account(account_id, status="failed", stage=f"{cur_step} 失败", message=err)
            with self._lock:
                self._fail += 1
                self._done += 1


    def refresh_session_1s(self, account_id: str) -> dict[str, Any]:
        from src.protocol_login import refresh_with_cookie
        acc = self.db.get_account(account_id)
        if not acc:
            return {"ok": False, "error": "账号不存在"}
        st = str(acc.get("session_token") or "").strip()
        if not st and acc.get("session_json"):
            try:
                st = str(json.loads(acc["session_json"]).get("sessionToken") or "").strip()
            except Exception:
                st = ""
        if not st:
            return {"ok": False, "error": "该账号暂无 sessionToken，无法 1s 刷新"}
        cfg = self.db.get_settings()
        proxy = self._next_proxy(list(cfg.get("proxy_pool") or []))
        req_timeout = int(cfg.get("request_timeout") or 30)
        try:
            res = refresh_with_cookie(
                session_token=st,
                proxy=proxy,
                timeout=req_timeout,
                locale=str(cfg.get("browser_locale") or ""),
                user_agent=str(cfg.get("user_agent") or ""),
            )
            sp = res.session if isinstance(getattr(res, "session", None), dict) else {}
            if not sp or not sp.get("accessToken"):
                return {"ok": False, "error": "Cookie 已过期，请点「🔑拿Session」重新登录"}
            new_st = str(getattr(res, "session_token", "") or sp.get("sessionToken") or st)
            plan = str((sp.get("account") or {}).get("planType") or "")
            if str(acc.get("recharge_status") or "").lower() == "success" and plan.lower() != "plus":
                plan = "plus"
            upd_r: dict[str, Any] = {
                "session_ready": 1,
                "session_json": json.dumps(sp, ensure_ascii=False),
                "access_token": str(sp.get("accessToken") or ""),
                "session_token": new_st,
                "plan_type": plan,
                "session_expires": str(sp.get("expires") or ""),
            }
            if plan.lower() == "plus":
                upd_r["promos_json"] = "[]"
                upd_r["promo_summary"] = ""
            self.db.update_account(account_id, **upd_r)
            self.db.append_log(account_id, f"[1s刷新] Cookie 刷新 Session 成功 (plan={plan or '-'})")
            return {"ok": True, "plan_type": plan, "expires": str(sp.get("expires") or "")}
        except Exception as e:
            return {"ok": False, "error": f"1s 刷新失败: {e}"}

    def _resolve_link_creds(self, svc: str, override_url: str = "", override_pw: str = "") -> tuple[str, str]:
        cfg = self.db.get_settings()
        base_url = str(override_url or cfg.get(f"link_{svc}_url") or f"http://127.0.0.1:{svc}").strip().rstrip("/")
        pwd = str(override_pw or cfg.get(f"link_{svc}_password") or "").strip()
        if not pwd:
            key_map = {
                "5020": ("WEBUI_PASSWORD", "ADMIN_PASSWORD"),
                "5015": ("WEBUI_AUTH_CODE", "ADMIN_PASSWORD", "WEBUI_PASSWORD", "CODEX_WEBUI_PASSWORD"),
            }
            ep = resolve_service_env_path(svc)
            keys = key_map.get(svc, ())
            if ep is not None:
                try:
                    for line in ep.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        if k.strip() in keys and v.strip():
                            pwd = v.strip().strip('"').strip("'")
                            break
                except Exception:
                    pass
        return base_url, pwd

    def _login_5020_session(self, base_url: str, pwd: str):
        import requests as _req
        sess = _req.Session()
        if pwd:
            lr = sess.post(f"{base_url}/login", data={"password": pwd}, timeout=8, allow_redirects=False)
            if lr.status_code not in (200, 302, 303):
                sess.close()
                raise RuntimeError(f"5020 登录失败 (HTTP {lr.status_code})")
            if lr.status_code in (302, 303) and "/login" in str(lr.headers.get("Location") or ""):
                sess.close()
                raise RuntimeError("5020 管理密码错误")
        return sess

    def get_link_status(self) -> dict[str, Any]:
        from src.codex_linker import CodexReceiverHttpClient
        out: dict[str, Any] = {"5020": {"ok": False}, "5015": {"ok": False}}

        # Check 5020 + half-price CDK pool
        url5020, pw5020 = self._resolve_link_creds("5020")
        try:
            s = self._login_5020_session(url5020, pw5020)
            try:
                hr = s.get(f"{url5020}/health", timeout=5)
                cdks = s.get(f"{url5020}/api/ph5/cdks", timeout=6).json()
                counts = cdks.get("counts") or {}
                out["5020"] = {
                    "ok": hr.status_code == 200,
                    "url": url5020,
                    "cdk_available": int(counts.get("available") or 0),
                    "cdk_total": int(counts.get("total") or 0),
                    "detail": f"5020 正常 · 半价 CDK 可用 {int(counts.get('available') or 0)}/{int(counts.get('total') or 0)}",
                }
            finally:
                s.close()
        except Exception as e:
            out["5020"] = {"ok": False, "url": url5020, "detail": str(e)}

        # Check 5015 via CodexReceiverHttpClient (JSON auth)
        url5015, pw5015 = self._resolve_link_creds("5015")
        try:
            cli = CodexReceiverHttpClient(url5015, pw5015, timeout=6.0)
            ov = cli.overview()
            out["5015"] = {
                "ok": True,
                "url": url5015,
                "detail": "5015 接码机连接与鉴权正常",
                "overview_ok": bool(ov),
            }
        except Exception as e:
            out["5015"] = {"ok": False, "url": url5015, "detail": str(e)}

        return out

    def push_accounts(
        self,
        account_ids: list[str],
        target_service: str,
        *,
        auto_recharge: bool = False,
        auto_submit: bool = True,
    ) -> dict[str, Any]:
        from src.codex_linker import CodexReceiverHttpClient
        svc = str(target_service or "").strip().lower()
        if svc not in {"5020", "5015"}:
            return {"ok": False, "error": "仅支持推送到 5020 或 5015"}
        base_url, pwd = self._resolve_link_creds(svc)

        accs = [self.db.get_account(aid) for aid in account_ids]
        accs = [a for a in accs if a]
        if not accs:
            return {"ok": False, "error": "没有可推送的账号"}

        lines = []
        for a in accs:
            lines.append(f"{a['current_email']}----{a['password']}----{a['totp_secret']}")
        text_blob = chr(10).join(lines)
        now = _now_iso()

        if svc == "5020":
            sess = self._login_5020_session(base_url, pwd)
            try:
                r = sess.post(f"{base_url}/api/accounts/import", json={"text": text_blob}, timeout=15)
                if r.status_code >= 400:
                    return {"ok": False, "error": f"推送 5020 失败 (HTTP {r.status_code}): {r.text[:160]}"}
                recharged_ids: list[str] = []
                recharge_msg = ""
                if auto_recharge:
                    # Look up imported account IDs in 5020 by email and start half-price recharge
                    lr = sess.get(f"{base_url}/api/accounts", timeout=10).json()
                    email_set = {a["current_email"].strip().lower() for a in accs}
                    id_map = {
                        str(item.get("email") or "").strip().lower(): str(item.get("id") or "")
                        for item in (lr.get("accounts") or [])
                        if str(item.get("email") or "").strip().lower() in email_set
                    }
                    recharged_ids = [v for v in id_map.values() if v]
                    if recharged_ids:
                        rr = sess.post(
                            f"{base_url}/api/ph5/recharge/start",
                            json={"account_ids": recharged_ids},
                            timeout=15,
                        )
                        if rr.status_code < 400:
                            recharge_msg = f"并已启动 {len(recharged_ids)} 个账号的半价开 Plus 任务"
                        else:
                            recharge_msg = f"（已导入 5020，但启动半价充值提示：{rr.text[:120]}）"
                for a in accs:
                    self.db.update_account(a["id"], pushed_5020_at=now)
                    self.db.append_log(a["id"], f"[联动5020] 已推送到 5020 {recharge_msg}".strip())
                return {
                    "ok": True,
                    "pushed": len(accs),
                    "service": "5020",
                    "auto_recharge": auto_recharge,
                    "recharge_started": len(recharged_ids),
                    "detail": f"已推送 {len(accs)} 个到 5020 {recharge_msg}".strip(),
                }
            finally:
                sess.close()
        else:
            cli = CodexReceiverHttpClient(base_url, pwd, timeout=15.0)
            cli.import_accounts(lines, source="password_totp")
            submitted = 0
            submit_errs: list[str] = []
            for a in accs:
                sms_st = "已导入待接码"
                if auto_submit:
                    try:
                        cli.submit_account(a["current_email"], force=False)
                        submitted += 1
                        sms_st = "已入接码队列"
                    except Exception as se:
                        submit_errs.append(f"{a['current_email']}: {se}")
                        sms_st = f"入队提示: {str(se)[:40]}"
                self.db.update_account(a["id"], pushed_5015_at=now, sms_status=sms_st)
                self.db.append_log(a["id"], f"[联动5015] 已推送到接码机 ({sms_st})")
            detail = f"已推送 {len(accs)} 个到 5015"
            if auto_submit:
                detail += f"，自动提交接码队列 {submitted} 个"
            return {
                "ok": True,
                "pushed": len(accs),
                "submitted": submitted,
                "service": "5015",
                "detail": detail,
                "warnings": submit_errs[:5],
            }

    def sync_5015_status(self) -> dict[str, Any]:
        from src.codex_linker import CodexReceiverHttpClient
        accs = self.db.list_accounts(include_secrets=False)
        targets = [a for a in accs if a.get("pushed_5015_at") or str(a.get("plan_type") or "").lower() == "plus"]
        if not targets:
            return {"ok": True, "synced": 0, "detail": "暂无需要同步接码状态的账号"}
        base_url, pwd = self._resolve_link_creds("5015")
        cli = CodexReceiverHttpClient(base_url, pwd, timeout=12.0)
        emails = [a["current_email"] for a in targets]
        st_map = cli.status_batch(emails)
        cost_map: dict[str, dict[str, Any]] = {}
        try:
            acc_res = cli._request_json("GET", "/api/accounts")
            for item in (acc_res.get("accounts") or acc_res.get("items") or []):
                if isinstance(item, dict) and item.get("email"):
                    cost_map[str(item["email"]).strip().lower()] = item
        except Exception:
            pass

        updated = 0
        verified_cnt = 0
        for a in targets:
            em = a["current_email"]
            el = em.strip().lower()
            info = st_map.get(el) or st_map.get(em)
            cinfo = cost_map.get(el) or {}
            if not isinstance(info, dict) and not cinfo:
                continue
            info = info if isinstance(info, dict) else {}
            raw_st = str(info.get("state") or info.get("status") or info.get("sms_status") or "").strip().lower()
            phone = str(info.get("phone_number") or info.get("phone") or cinfo.get("sms_phone") or "").strip()
            is_done = raw_st in {"ready", "completed", "success", "done"} or bool(info.get("credential_ready")) or bool(cinfo.get("sms_verified"))
            label_map = {
                "ready": "✅ 已接码",
                "success": "✅ 已接码",
                "completed": "✅ 已接码",
                "done": "✅ 已接码",
                "running": "⏳ 接码中",
                "queued": "🕒 队列中",
                "pending": "🕒 待接码",
                "idle": "🕒 待接码",
                "failed": "❌ 接码失败",
            }
            lbl = "✅ 已接码" if is_done else label_map.get(raw_st, raw_st or "已同步")
            if phone and is_done:
                lbl = f"✅ 已接码 ({phone})"
            usd = float(cinfo.get("sms_cost_usd") or info.get("sms_cost_usd") or 0.0)
            cny = float(cinfo.get("sms_cost_cny") or info.get("sms_cost_cny") or (round(usd * 7.25, 2) if usd > 0 else 0.0))
            rtask = info.get("recent_task") if isinstance(info.get("recent_task"), dict) else (cinfo.get("recent_task") if isinstance(cinfo.get("recent_task"), dict) else {})
            rt_stage = str(rtask.get("stage") or rtask.get("status") or info.get("stage") or "").strip()
            rt_msg = str(rtask.get("message") or rtask.get("error") or info.get("message") or info.get("error") or "").strip()
            detail_parts = [x for x in (rt_stage, rt_msg) if x and x.lower() not in {"idle", "none"}]
            sms_detail = " · ".join(detail_parts)[:220] if detail_parts else lbl
            upd_fields: dict[str, Any] = {"sms_status": lbl, "sms_verified": 1 if is_done else 0, "sms_detail": sms_detail}
            if usd > 0:
                upd_fields["sms_cost_usd"] = round(usd, 4)
            if cny > 0:
                upd_fields["sms_cost_cny"] = round(cny, 2)
            # Sync Codex OAuth credential JSON from 5015 codex_accounts folder
            try:
                codex_dir = Path("/opt/codex-auto-sms-receiver/data/codex_accounts")
                if codex_dir.is_dir():
                    cands = [
                        codex_dir / f"codex-{el}-plus.json",
                        codex_dir / f"codex-{el}-pro.json",
                        codex_dir / f"codex-{el}-free.json",
                        codex_dir / f"codex-{el}.json",
                    ]
                    hit_f = next((f for f in cands if f.is_file()), None)
                    if hit_f is None:
                        matches = sorted(codex_dir.glob(f"*{el}*.json"), key=lambda x: x.stat().st_mtime, reverse=True)
                        hit_f = matches[0] if matches else None
                    if hit_f is not None:
                        raw_cj = hit_f.read_text(encoding="utf-8", errors="replace").strip()
                        if raw_cj.startswith("{"):
                            upd_fields["codex_json"] = raw_cj
                            upd_fields["codex_ready"] = 1
                            try:
                                cobj = json.loads(raw_cj)
                                if cobj.get("subscription_active_until"):
                                    upd_fields["plus_active_until"] = str(cobj["subscription_active_until"])[:10]
                            except Exception:
                                pass
            except Exception:
                pass
            prev_detail = str(a.get("sms_detail") or "")
            self.db.update_account(a["id"], **upd_fields)
            if sms_detail and sms_detail != prev_detail:
                self.db.append_log(a["id"], f"[5015接码] {sms_detail}")
            updated += 1
            if is_done:
                verified_cnt += 1
        return {"ok": True, "synced": updated, "verified": verified_cnt, "detail": f"已同步 {updated} 个账号（其中 {verified_cnt} 个已接码）"}

    def probe_account_promos(self, account_id: str) -> dict[str, Any]:
        acc = self.db.get_account(account_id)
        if not acc:
            return {"ok": False, "id": account_id, "error": "账号不存在"}
        at = str(acc.get("access_token") or "").strip()
        if not at and acc.get("session_json"):
            try:
                sp = json.loads(acc["session_json"])
                at = str(sp.get("accessToken") or "").strip()
            except Exception:
                pass
        if not at:
            return {"ok": False, "id": account_id, "email": acc.get("current_email"), "error": "尚无 Session/accessToken，请先拿 Session"}

        cfg = self.db.get_settings()
        proxies = list(cfg.get("proxy_pool") or [])
        proxy = self._next_proxy(proxies)
        req_timeout = min(25, int(cfg.get("request_timeout") or 25))
        st = str(acc.get("session_token") or "").strip()

        from curl_cffi import requests as cffi_req
        headers = {
            "Authorization": f"Bearer {at}",
            "Accept": "application/json",
            "User-Agent": str(cfg.get("user_agent") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
            "Origin": "https://chatgpt.com",
            "Referer": "https://chatgpt.com/",
        }
        if st:
            headers["Cookie"] = f"__Secure-next-auth.session-token={st}"
        kwargs: dict[str, Any] = {"headers": headers, "timeout": req_timeout, "impersonate": "chrome131"}
        if proxy:
            kwargs["proxies"] = {"http": proxy, "https": proxy}

        resp = cffi_req.get("https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27", **kwargs)
        if resp.status_code == 401:
            # Access token expired (or invalidated after email change) -> auto 1s Cookie refresh and retry once
            ref = self.refresh_session_1s(account_id)
            if ref.get("ok"):
                acc2 = self.db.get_account(account_id) or acc
                new_at = str(acc2.get("access_token") or "").strip()
                new_st = str(acc2.get("session_token") or "").strip()
                if new_at:
                    headers["Authorization"] = f"Bearer {new_at}"
                    if new_st:
                        headers["Cookie"] = f"__Secure-next-auth.session-token={new_st}"
                    resp = cffi_req.get("https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27", **kwargs)
        if resp.status_code != 200:
            hint = "（Session 已失效，请先点「🔑拿Session」刷新）" if resp.status_code == 401 else ""
            return {"ok": False, "id": account_id, "email": acc.get("current_email"), "error": f"OpenAI 返回 HTTP {resp.status_code}{hint}"}
        try:
            data = resp.json()
        except Exception:
            return {"ok": False, "id": account_id, "email": acc.get("current_email"), "error": "返回内容非 JSON（可能被 CF 拦截）"}

        parsed = parse_all_promo_campaigns(data)
        is_plus_now = str(parsed.get("plan_type") or "").lower() == "plus" or str(acc.get("recharge_status") or "").lower() == "success"
        upd: dict[str, Any] = {
            "promos_json": "[]" if is_plus_now else json.dumps(parsed["promos"], ensure_ascii=False),
            "promo_summary": "" if is_plus_now else parsed["summary"],
            "promo_checked_at": _now_iso(),
        }
        if is_plus_now:
            upd["plan_type"] = "plus"
        elif parsed.get("plan_type"):
            upd["plan_type"] = parsed["plan_type"]
        if parsed.get("expires_at"):
            upd["plus_active_until"] = str(parsed["expires_at"])[:10]
        self.db.update_account(account_id, **upd)
        self.db.append_log(account_id, f"[优惠探测] 套餐={parsed['plan_type']} 结果={parsed['summary']}")
        return {"ok": True, "id": account_id, "email": acc.get("current_email"), **parsed}

    def probe_promos_batch(self, account_ids: list[str] | None = None) -> dict[str, Any]:
        if account_ids:
            targets = list(account_ids)
        else:
            all_accs = self.db.list_accounts(include_secrets=False)
            targets = [a["id"] for a in all_accs if a.get("has_session")]
        if not targets:
            return {"ok": True, "checked": 0, "hit": 0, "failed": 0, "items": []}
        results = []
        with ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
            for r in pool.map(self.probe_account_promos, targets):
                results.append(r)
        checked = sum(1 for r in results if r.get("ok"))
        hit = sum(1 for r in results if r.get("ok") and r.get("promos"))
        failed = len(results) - checked
        return {"ok": True, "checked": checked, "hit": hit, "failed": failed, "items": results}


    def _ph5_client(self):
        from src.ph5_client import Ph5Client, DEFAULT_PH5_BASE_URL
        cfg = self.db.get_settings()
        base = str(cfg.get("ph5_api_base") or DEFAULT_PH5_BASE_URL).strip() or DEFAULT_PH5_BASE_URL
        proxies = list(cfg.get("proxy_pool") or [])
        return Ph5Client(base_url=base, timeout=30, proxy_getter=lambda: self._next_proxy(proxies))

    def inspect_cdks(self, codes: list[str] | None = None) -> dict[str, Any]:
        if codes:
            targets = [str(c).strip() for c in codes if str(c).strip()]
        else:
            targets = [c["code"] for c in self.db.list_cdks(status="available")]
        if not targets:
            return {"ok": True, "checked": 0, "usable": 0, "invalid": 0}
        cli = self._ph5_client()
        now = _now_iso()

        def _one(code: str) -> dict[str, Any]:
            try:
                res = cli.inspect_cdk(code)
                usable = bool(res.get("usable"))
                st = "available" if usable else ("used" if str(res.get("status") or "").lower() in {"used", "redeemed"} else "invalid")
                self.db.update_cdk(
                    code,
                    status=st,
                    plan_label=str(res.get("plan_label") or ""),
                    status_text=str(res.get("status_text") or st),
                    checked_at=now,
                )
                return {"code": code, "ok": True, "usable": usable, "status": st}
            except Exception as e:
                self.db.update_cdk(code, status_text=f"检测异常: {str(e)[:80]}", checked_at=now)
                return {"code": code, "ok": False, "usable": False, "error": str(e)}

        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            items = list(pool.map(_one, targets))
        usable_cnt = sum(1 for x in items if x.get("usable"))
        inv_cnt = sum(1 for x in items if x.get("ok") and not x.get("usable"))
        return {"ok": True, "checked": len(items), "usable": usable_cnt, "invalid": inv_cnt, "counts": self.db.cdk_counts()}

    def recharge_status(self) -> dict[str, Any]:
        with self._recharge_lock:
            return {
                "running": self._recharge_running,
                "total": self._recharge_total,
                "done": self._recharge_done,
                "ok": self._recharge_ok,
                "fail": self._recharge_fail,
                "queued": len(self._recharge_queue),
                "active": len(self._recharge_active),
                "ok_goal": self._recharge_ok_goal,
                "reserve": len(self._recharge_reserve_pool),
                "concurrency": self._recharge_conc,
                "queued_ids": list(self._recharge_queue)[:50],
            }

    def clear_recharge_queue(self) -> dict[str, Any]:
        with self._recharge_lock:
            pending = list(self._recharge_queue)
            self._recharge_queue.clear()
            self._recharge_queued_set.clear()
            self._recharge_reserve_pool.clear()
            self._recharge_reserve_set.clear()
            self._recharge_ok_goal = 0
            self._recharge_total = max(self._recharge_done + len(self._recharge_active), self._recharge_total - len(pending))
        for aid in pending:
            try:
                self.db.update_account(aid, recharge_status="", recharge_message="已移出充值队列")
                self.db.append_log(aid, "[半价开Plus] 已从充值队列移除")
            except Exception:
                pass
        return self.recharge_status()

    def stop_recharge_plus(self) -> dict[str, Any]:
        self._recharge_stop.set()
        with self._recharge_lock:
            pending = list(self._recharge_queue)
            self._recharge_queue.clear()
            self._recharge_queued_set.clear()
            self._recharge_reserve_pool.clear()
            self._recharge_reserve_set.clear()
            self._recharge_ok_goal = 0
            self._recharge_total = max(self._recharge_done + len(self._recharge_active), self._recharge_total - len(pending))
        for aid in pending:
            try:
                self.db.update_account(aid, recharge_status="", recharge_message="队列已手动停止")
            except Exception:
                pass
        return self.recharge_status()

    def start_recharge_plus(
        self,
        account_ids: list[str] | None = None,
        *,
        limit: int = 0,
        concurrency: int | None = None,
        auto_push_5015: bool | None = None,
        require_email_rebound: bool | None = None,
        require_totp_rebound: bool | None = None,
        fill_to_success: bool | None = None,
    ) -> dict[str, Any]:
        cfg_now = self.db.get_settings()
        req_email = bool(cfg_now.get("recharge_require_email_rebound", True)) if require_email_rebound is None else bool(require_email_rebound)
        req_totp = bool(cfg_now.get("recharge_require_totp_rebound", True)) if require_totp_rebound is None else bool(require_totp_rebound)
        fill_on = bool(cfg_now.get("recharge_fill_to_success", False)) if fill_to_success is None else bool(fill_to_success)
        with self._recharge_lock:
            if account_ids:
                candidates = [str(x).strip() for x in account_ids if str(x).strip()]
            else:
                all_accs = self.db.list_accounts(include_secrets=False)
                candidates = [
                    a["id"] for a in all_accs
                    if str(a.get("plan_type") or "").lower() != "plus"
                    and str(a.get("recharge_status") or "").lower() != "success"
                    and a.get("has_session")
                    and (not req_email or bool(a.get("email_rebound")))
                    and (not req_totp or bool(a.get("totp_rebound")))
                    and str(a.get("status") or "").lower() not in {"failed", "running"}
                ]
            # Deduplicate and skip accounts already queued or actively recharging
            targets: list[str] = []
            seen_new: set[str] = set()
            for aid in candidates:
                if aid in seen_new or aid in self._recharge_active or aid in self._recharge_queued_set:
                    continue
                seen_new.add(aid)
                targets.append(aid)
            reserve_targets: list[str] = []
            if limit and int(limit) > 0:
                if fill_on:
                    reserve_targets = targets[int(limit):]
                targets = targets[:int(limit)]
            if not targets:
                if self._recharge_running and candidates:
                    raise RuntimeError("所选或符合条件的账号已在充值队列中执行/排队，无需重复追加")
                conds = ["已拿 Session"]
                if req_email:
                    conds.append("已换绑邮箱")
                if req_totp:
                    conds.append("已换 2FA")
                raise RuntimeError(f"没有符合条件的待充半价账号（当前要求：{' + '.join(conds)}）")
            if self.db.cdk_counts()["available"] <= 0:
                raise RuntimeError("半价 CDK 库存为 0，请先在「CDK 仓库」导入 CDK 卡密")

            raw_conc = concurrency if concurrency is not None and int(concurrency) > 0 else int(cfg_now.get("concurrency") or self._recharge_conc or 2)
            self._recharge_conc = max(1, min(5, int(raw_conc)))

            was_running = self._recharge_running
            if not was_running:
                self._recharge_stop.clear()
                self._recharge_running = True
                self._recharge_total = 0
                self._recharge_done = 0
                self._recharge_ok = 0
                self._recharge_fail = 0
                self._recharge_queue.clear()
                self._recharge_queued_set.clear()
                self._recharge_reserve_pool.clear()
                self._recharge_reserve_set.clear()
                self._recharge_ok_goal = 0

            for aid in targets:
                self._recharge_queue.append(aid)
                self._recharge_queued_set.add(aid)
            if fill_on and limit and int(limit) > 0:
                self._recharge_ok_goal += int(limit)
                for raid in reserve_targets:
                    if raid not in self._recharge_active and raid not in self._recharge_queued_set and raid not in self._recharge_reserve_set:
                        self._recharge_reserve_pool.append(raid)
                        self._recharge_reserve_set.add(raid)
            self._recharge_total += len(targets)
            queued_now = len(self._recharge_queue)

        auto_push_on = bool(cfg_now.get("auto_push_5015_after_plus")) if auto_push_5015 is None else bool(auto_push_5015)
        r_total_init = 5 if auto_push_on else 4
        for aid in targets:
            try:
                self.db.update_account(aid, recharge_status="queued", recharge_message=f"0/{r_total_init} 已加入充值队列，等待执行…")
                self.db.append_log(
                    aid,
                    f"[半价开Plus] {'已追加进队列' if was_running else '已加入充值队列'}（当前排队 {queued_now} 个，并发 {self._recharge_conc}）",
                )
            except Exception:
                pass

        save_patch: dict[str, Any] = {}
        if auto_push_5015 is not None:
            save_patch["auto_push_5015_after_plus"] = bool(auto_push_5015)
        if require_email_rebound is not None:
            save_patch["recharge_require_email_rebound"] = bool(require_email_rebound)
        if require_totp_rebound is not None:
            save_patch["recharge_require_totp_rebound"] = bool(require_totp_rebound)
        if fill_to_success is not None:
            save_patch["recharge_fill_to_success"] = bool(fill_to_success)
        if save_patch:
            try:
                self.db.save_settings(save_patch)
            except Exception:
                pass

        if not was_running:
            def _bg():
                in_flight: list[threading.Thread] = []
                try:
                    while True:
                        in_flight = [t for t in in_flight if t.is_alive()]
                        if self._recharge_stop.is_set():
                            if not in_flight:
                                break
                            time.sleep(0.3)
                            continue
                        next_ids: list[str] = []
                        canceled_goal_ids: list[str] = []
                        promoted_ids: list[str] = []
                        with self._recharge_lock:
                            # If target success goal mode is active:
                            if self._recharge_ok_goal > 0:
                                if self._recharge_ok >= self._recharge_ok_goal:
                                    # Goal reached: cancel unstarted queued items & clear reserve pool
                                    canceled_goal_ids = list(self._recharge_queue)
                                    self._recharge_queue.clear()
                                    self._recharge_queued_set.clear()
                                    self._recharge_reserve_pool.clear()
                                    self._recharge_reserve_set.clear()
                                    self._recharge_total = max(self._recharge_done + len(self._recharge_active), self._recharge_total - len(canceled_goal_ids))
                                else:
                                    needed = self._recharge_ok_goal - (self._recharge_ok + len(self._recharge_active) + len(self._recharge_queue))
                                    while needed > 0 and self._recharge_reserve_pool:
                                        if self.db.cdk_counts()["available"] <= 0:
                                            self._recharge_reserve_pool.clear()
                                            self._recharge_reserve_set.clear()
                                            break
                                        cand_id = self._recharge_reserve_pool.popleft()
                                        self._recharge_reserve_set.discard(cand_id)
                                        if cand_id in self._recharge_active or cand_id in self._recharge_queued_set:
                                            continue
                                        ca = self.db.get_account(cand_id)
                                        if not ca:
                                            continue
                                        if str(ca.get("plan_type") or "").lower() == "plus" or str(ca.get("recharge_status") or "").lower() == "success":
                                            continue
                                        if str(ca.get("status") or "").lower() in {"failed", "running"}:
                                            continue
                                        self._recharge_queue.append(cand_id)
                                        self._recharge_queued_set.add(cand_id)
                                        self._recharge_total += 1
                                        promoted_ids.append(cand_id)
                                        needed -= 1

                            slots = max(1, min(5, int(self._recharge_conc or 2))) - len(in_flight)
                            while slots > 0 and self._recharge_queue:
                                aid = self._recharge_queue.popleft()
                                self._recharge_queued_set.discard(aid)
                                self._recharge_active.add(aid)
                                next_ids.append(aid)
                                slots -= 1
                            if not next_ids and not in_flight and not self._recharge_queue:
                                break
                        for cid in canceled_goal_ids:
                            try:
                                self.db.update_account(cid, recharge_status="", recharge_message="已达目标成功数，取消排队")
                            except Exception:
                                pass
                        for pid in promoted_ids:
                            try:
                                self.db.update_account(pid, recharge_status="queued", recharge_message=f"0/{r_total_init} 前序失败，自动补位排队…")
                                self.db.append_log(pid, f"[半价开Plus] 前序账号充值失败，已自动从候选池顺延补位（目标成功 {self._recharge_ok_goal} 个）")
                            except Exception:
                                pass
                        for aid in next_ids:
                            wt = threading.Thread(
                                target=self._recharge_one_plus_guarded,
                                args=(aid,),
                                name=f"wb-recharge-{aid[:6]}",
                                daemon=True,
                            )
                            in_flight.append(wt)
                            wt.start()
                        time.sleep(0.25)
                finally:
                    with self._recharge_lock:
                        self._recharge_running = False
                        self._recharge_active.clear()
                        self._recharge_queued_set.clear()
                        self._recharge_reserve_pool.clear()
                        self._recharge_reserve_set.clear()
                        self._recharge_ok_goal = 0

            t = threading.Thread(target=_bg, name="wb-recharge-plus", daemon=True)
            with self._recharge_lock:
                self._recharge_thread = t
            t.start()

        st = self.recharge_status()
        st["appended"] = len(targets)
        st["was_running"] = was_running
        return st

    def _recharge_one_plus_guarded(self, account_id: str) -> None:
        try:
            self._recharge_one_plus(account_id)
        finally:
            with self._recharge_lock:
                self._recharge_active.discard(account_id)

    def _recharge_one_plus(self, account_id: str) -> None:
        if self._recharge_stop.is_set():
            return
        acc = self.db.get_account(account_id)
        if not acc:
            return
        em = acc["current_email"]
        if str(acc.get("plan_type") or "").lower() == "plus" or str(acc.get("recharge_status") or "").lower() == "success":
            self.db.update_account(account_id, recharge_status="success", recharge_message="已是 Plus 会员")
            with self._recharge_lock:
                self._recharge_done += 1
                self._recharge_ok += 1
            return

        cfg_init = self.db.get_settings()
        r_total = 5 if cfg_init.get("auto_push_5015_after_plus") else 4
        r_step = f"1/{r_total}"
        self.db.update_account(account_id, recharge_status="running", recharge_message=f"{r_step} 校验 Session 与半价资格…")
        self.db.append_log(account_id, f"[半价开Plus] 开始为 {em} 发起原生半价充值")

        def _is_transient_net_err(msg: str) -> bool:
            low = (msg or "").lower()
            return any(k in low for k in (
                "ssl_connect", "connection closed", "connection reset",
                "timed out", "timeout", "proxy", "curl:", "http 403",
                "remote disconnected", "eof", "ssl_error", "empty reply",
                "could not connect", "failed to perform",
            ))

        def _is_session_refresh_err(msg: str) -> bool:
            low = (msg or "").lower()
            return any(k in low for k in (
                "重新登录", "最新 session", "刷新", "卡密已自动保留",
                "session", "expired", "unauthorized", "401",
            ))

        def _probe_with_retry() -> dict[str, Any]:
            for p_try in range(2):
                try:
                    res = self.probe_account_promos(account_id)
                except Exception as pexc:
                    if p_try == 0 and _is_transient_net_err(str(pexc)):
                        self.db.append_log(account_id, f"[半价开Plus] ⚠ 资格校验遇网络/代理异常，切代理重试: {str(pexc)[:120]}")
                        time.sleep(1.5)
                        continue
                    raise
                if res.get("ok") or p_try > 0 or not _is_transient_net_err(str(res.get("error") or "")):
                    return res
                self.db.append_log(account_id, f"[半价开Plus] ⚠ 资格校验遇代理/风控异常，切代理重试: {str(res.get('error') or '')[:120]}")
                time.sleep(1.5)
            return res

        def _relogin_and_save(reason: str) -> dict[str, Any]:
            nonlocal acc
            self.db.update_account(account_id, recharge_message=f"{r_step} {reason}，正在切代理重登…")
            self.db.append_log(account_id, f"[半价开Plus] {reason}，开始切代理重新登录获取最新 Session")
            last_login_exc: Exception | None = None
            for l_try in range(2):
                cfg = self.db.get_settings()
                proxy = self._next_proxy(list(cfg.get("proxy_pool") or []))
                try:
                    sd = _login_for_change_email(
                        email=em,
                        password=acc["password"],
                        totp_secret=acc["totp_secret"],
                        proxy=proxy,
                        timeout=int(cfg.get("request_timeout") or 45),
                        cfg=cfg,
                        log=lambda m: self.db.append_log(account_id, m),
                    )
                    sp_obj = sd.get("_raw_session") if isinstance(sd.get("_raw_session"), dict) else {}
                    if sp_obj:
                        self.db.update_account(
                            account_id,
                            session_ready=1,
                            session_json=json.dumps(sp_obj, ensure_ascii=False),
                            access_token=str(sd.get("access_token") or ""),
                            session_token=str(sd.get("session_token") or ""),
                            plan_type=str((sp_obj.get("account") or {}).get("planType") or ""),
                            session_expires=str(sp_obj.get("expires") or ""),
                        )
                    acc = self.db.get_account(account_id) or acc
                    return sp_obj
                except Exception as lexc:
                    last_login_exc = lexc
                    if l_try == 0 and _is_transient_net_err(str(lexc)):
                        self._mark_proxy_bad(proxy)
                        self.db.append_log(account_id, f"[半价开Plus] ⚠ 重登遇网络/代理异常，拉黑原代理并切代理重试: {str(lexc)[:120]}")
                        time.sleep(1.5)
                        continue
                    raise
            raise last_login_exc or RuntimeError("自动重登失败")

        try:
            pr = _probe_with_retry()
            if not pr.get("ok"):
                _relogin_and_save("Session 失效")
                pr = _probe_with_retry()
            if not pr.get("ok"):
                raise RuntimeError(f"无法校验资格: {pr.get('error')}")
            if str(pr.get("plan_type") or "").lower() == "plus":
                self.db.update_account(account_id, plan_type="plus", recharge_status="success", recharge_message="已是 Plus 会员", recharged_at=_now_iso())
                with self._recharge_lock:
                    self._recharge_done += 1
                    self._recharge_ok += 1
                return
            has_plus_promo = any(str(p.get("plan") or "").lower() == "plus" for p in (pr.get("promos") or []))
            if not has_plus_promo:
                raise RuntimeError(f"该账号不符合 Plus 半价资格（当前：{pr.get('summary') or '无优惠'}）")

            acc = self.db.get_account(account_id) or acc
            session_obj = json.loads(acc["session_json"]) if acc.get("session_json") else {}
            if not session_obj or not session_obj.get("accessToken"):
                raise RuntimeError("缺少完整 Session JSON")

            cli = self._ph5_client()
            last_err = ""
            cdk_invalid_tries = 0
            session_retried = False
            net_submit_retried = False
            for _attempt in range(6):
                if self._recharge_stop.is_set():
                    raise RuntimeError("用户手动停止")
                cdk = self.db.claim_cdk(account_id, em)
                if not cdk:
                    raise RuntimeError("半价 CDK 库存不足")
                r_step = f"2/{r_total}"
                self.db.update_account(account_id, recharge_cdk=cdk, recharge_message=f"{r_step} 已锁定 CDK，正在提交充值…")
                self.db.append_log(account_id, f"[半价开Plus] 已锁定 CDK={cdk[:8]}… 提交充值")
                try:
                    sub = cli.submit_recharge(cdk, session_obj)
                except Exception as exc:
                    err_s = str(exc)
                    low = err_s.lower()
                    if any(k in low for k in ("used", "invalid", "not found", "已使用", "无效", "不存在")):
                        self.db.update_cdk(cdk, status="invalid", status_text=err_s[:80])
                        last_err = err_s
                        cdk_invalid_tries += 1
                        if cdk_invalid_tries >= 3:
                            break
                        continue
                    self.db.release_cdk(cdk)
                    if not session_retried and _is_session_refresh_err(err_s):
                        session_retried = True
                        self.db.append_log(account_id, f"[半价开Plus] ⚠ 提交充值提示 Session 失效（已释放 CDK），自动重登刷新 Session 后重试 1 次: {err_s[:140]}")
                        fresh_sp = _relogin_and_save("充值提交阶段提示 Session 失效")
                        if fresh_sp and fresh_sp.get("accessToken"):
                            session_obj = fresh_sp
                            continue
                        raise RuntimeError("自动重登未获取到有效 Session")
                    if not net_submit_retried and _is_transient_net_err(err_s):
                        net_submit_retried = True
                        self.db.append_log(account_id, f"[半价开Plus] ⚠ 提交充值遇网络异常，已释放 CDK，2s 后重试 1 次: {err_s[:120]}")
                        time.sleep(2.0)
                        continue
                    raise

                tid = str(sub.get("task_id") or sub.get("id") or "").strip()
                if not tid:
                    self.db.release_cdk(cdk)
                    raise RuntimeError(f"提交未返回 task_id: {sub}")
                r_step = f"3/{r_total}"
                last_poll_msg = f"{r_step} 充值任务运行中 ({tid[:8]})…"
                self.db.update_account(account_id, recharge_task_id=tid, recharge_message=last_poll_msg)

                deadline = time.monotonic() + 300.0
                r_stage_map = {"queued": "排队中", "provisioning": "准备中", "activation": "开通中"}
                while time.monotonic() < deadline:
                    if self._recharge_stop.is_set():
                        raise RuntimeError("用户手动停止（任务已在远端提交）")
                    time.sleep(2.5)
                    tinfo = cli.get_task(tid)
                    tst = str(tinfo.get("status") or "running").lower()
                    if tst not in {"success", "failed"}:
                        rs = str(tinfo.get("stage") or "").lower()
                        rp = tinfo.get("progress")
                        rs_lbl = r_stage_map.get(rs, rs or "处理中")
                        p_str = f" · {int(rp)}%" if isinstance(rp, (int, float)) and rp > 0 else ""
                        new_msg = f"{r_step} 远端{rs_lbl}{p_str} ({tid[:8]})"
                        if new_msg != last_poll_msg:
                            last_poll_msg = new_msg
                            self.db.update_account(account_id, recharge_message=new_msg)
                    if tst == "success":
                        order_id = str(tinfo.get("order_id") or "")
                        self.db.update_cdk(cdk, status="used", order_id=order_id, used_at=_now_iso(), status_text="充值成功")
                        from datetime import timedelta as _td
                        cfg_now = self.db.get_settings()
                        unit_cost = float(cfg_now.get("cdk_unit_cost_cny") or 0.0)
                        est_until = (datetime.now(timezone.utc) + _td(days=30)).strftime("%Y-%m-%d")
                        r_step = f"4/{r_total}"
                        self.db.update_account(
                            account_id,
                            plan_type="plus",
                            promos_json="[]",
                            promo_summary="",
                            plus_cost_cny=unit_cost,
                            plus_active_until=est_until,
                            recharge_status="running",
                            recharge_message=f"{r_step} 开通成功，正在 1s 刷新 Session…",
                            recharged_at=_now_iso(),
                        )
                        self.db.append_log(account_id, f"[半价开Plus] ✅ 开通成功！order={order_id or '-'}")
                        try:
                            self.refresh_session_1s(account_id)
                        except Exception:
                            pass
                        cfg = self.db.get_settings()
                        if cfg.get("auto_push_5015_after_plus"):
                            r_step = f"5/{r_total}"
                            self.db.update_account(account_id, recharge_message=f"{r_step} 正在推送到 5015 接码…")
                            try:
                                self.push_accounts([account_id], "5015", auto_submit=True)
                                self.db.append_log(account_id, "[半价开Plus] 已自动推送到 5015 接码队列")
                            except Exception as pe:
                                self.db.append_log(account_id, f"[半价开Plus] 自动推 5015 失败: {pe}")
                        final_total = 5 if cfg.get("auto_push_5015_after_plus") else 4
                        self.db.update_account(
                            account_id,
                            recharge_status="success",
                            recharge_message=f"✅ 半价 Plus 开通成功 ({final_total}/{final_total})",
                        )
                        with self._recharge_lock:
                            self._recharge_done += 1
                            self._recharge_ok += 1
                        return
                    elif tst == "failed":
                        err_msg = str(tinfo.get("error") or tinfo.get("message") or "远端充值任务失败")
                        low = err_msg.lower()
                        if any(k in low for k in ("used", "invalid", "已使用", "无效")):
                            self.db.update_cdk(cdk, status="invalid", status_text=err_msg[:80])
                            last_err = err_msg
                            cdk_invalid_tries += 1
                            break
                        self.db.release_cdk(cdk)
                        if not session_retried and _is_session_refresh_err(err_msg):
                            session_retried = True
                            self.db.append_log(account_id, f"[半价开Plus] ⚠ 远端提示需刷新 Session（{err_msg[:100]}），已释放 CDK，正在切代理重登并重试 1 次…")
                            _relogin_and_save("远端要求刷新 Session")
                            session_obj = json.loads(acc["session_json"]) if acc.get("session_json") else {}
                            if not session_obj or not session_obj.get("accessToken"):
                                raise RuntimeError("自动重登后仍缺少完整 Session JSON")
                            last_err = err_msg
                            break
                        raise RuntimeError(err_msg)
                else:
                    raise RuntimeError("等待充值结果超时 (300s)")
                if cdk_invalid_tries >= 3:
                    break
            raise RuntimeError(last_err or "连续 3 张 CDK 均不可用")
        except Exception as exc:
            self.db.update_account(account_id, recharge_status="failed", recharge_message=f"[{r_step} 失败] {str(exc)[:200]}")
            self.db.append_log(account_id, f"[半价开Plus] ❌ 失败: {exc}")
            with self._recharge_lock:
                self._recharge_done += 1
                self._recharge_fail += 1
