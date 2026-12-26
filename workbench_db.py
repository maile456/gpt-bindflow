"""SQLite WAL persistence for GPT BindFlow Pipeline Workbench."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_PROXIES = [f"http://127.0.0.1:{p}" for p in range(31100, 31110)]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class WorkbenchDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._recent_logs: deque[dict[str, Any]] = deque(maxlen=250)
        self._log_seq = 0
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS accounts (
                        id TEXT PRIMARY KEY,
                        source_email TEXT NOT NULL,
                        current_email TEXT NOT NULL,
                        password TEXT NOT NULL,
                        totp_secret TEXT NOT NULL,
                        old_totp_secret TEXT DEFAULT '',
                        target_email TEXT DEFAULT '',
                        target_code_url TEXT DEFAULT '',
                        email_rebound INTEGER DEFAULT 0,
                        rebound_email_at TEXT DEFAULT '',
                        totp_rebound INTEGER DEFAULT 0,
                        rebound_totp_at TEXT DEFAULT '',
                        session_ready INTEGER DEFAULT 0,
                        session_json TEXT DEFAULT '',
                        session_token TEXT DEFAULT '',
                        access_token TEXT DEFAULT '',
                        plan_type TEXT DEFAULT '',
                        session_expires TEXT DEFAULT '',
                        status TEXT DEFAULT 'pending',
                        stage TEXT DEFAULT '待加工',
                        message TEXT DEFAULT '',
                        logs_json TEXT DEFAULT '[]',
                        exported_at TEXT DEFAULT '',
                        export_count INTEGER DEFAULT 0,
                        note TEXT DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);
                    CREATE INDEX IF NOT EXISTS idx_accounts_email ON accounts(current_email);
                    CREATE TABLE IF NOT EXISTS target_mailboxes (
                        id TEXT PRIMARY KEY,
                        pool TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        code_url TEXT NOT NULL,
                        status TEXT DEFAULT 'available',
                        assigned_account_id TEXT DEFAULT '',
                        expires_at TEXT DEFAULT '',
                        last_check_msg TEXT DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_targets_pool_status ON target_mailboxes(pool, status);
                    CREATE TABLE IF NOT EXISTS kv_settings (
                        k TEXT PRIMARY KEY,
                        v TEXT NOT NULL
                    );
                    """
                )
                # Seed default settings matching 5020 proxy pool
                row = conn.execute("SELECT v FROM kv_settings WHERE k='settings'").fetchone()
                if not row:
                    default_cfg = {
                        "proxy_pool": DEFAULT_PROXIES,
                        "concurrency": 3,
                        "otp_timeout": 180,
                        "poll_interval": 3,
                        "request_timeout": 45,
                        "clear_chats": True,
                        "logout_all": True,
                    }
                    conn.execute(
                        "INSERT INTO kv_settings(k, v) VALUES('settings', ?)",
                        (json.dumps(default_cfg, ensure_ascii=False),),
                    )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS cdks (
                        code TEXT PRIMARY KEY,
                        status TEXT NOT NULL DEFAULT 'available',
                        plan_label TEXT DEFAULT '',
                        status_text TEXT DEFAULT '',
                        assigned_account_id TEXT DEFAULT '',
                        assigned_email TEXT DEFAULT '',
                        order_id TEXT DEFAULT '',
                        checked_at TEXT DEFAULT '',
                        used_at TEXT DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                for tbl, col_def in (
                    ("target_mailboxes", "expires_at TEXT DEFAULT ''"),
                    ("target_mailboxes", "last_check_msg TEXT DEFAULT ''"),
                    ("accounts", "pushed_5020_at TEXT DEFAULT ''"),
                    ("accounts", "pushed_5015_at TEXT DEFAULT ''"),
                    ("accounts", "promos_json TEXT DEFAULT ''"),
                    ("accounts", "promo_summary TEXT DEFAULT ''"),
                    ("accounts", "promo_checked_at TEXT DEFAULT ''"),
                    ("accounts", "sms_status TEXT DEFAULT ''"),
                    ("accounts", "recharge_status TEXT DEFAULT ''"),
                    ("accounts", "recharge_cdk TEXT DEFAULT ''"),
                    ("accounts", "recharge_task_id TEXT DEFAULT ''"),
                    ("accounts", "recharge_message TEXT DEFAULT ''"),
                    ("accounts", "recharged_at TEXT DEFAULT ''"),
                    ("accounts", "plus_active_until TEXT DEFAULT ''"),
                    ("accounts", "plus_cost_cny REAL DEFAULT 0"),
                    ("accounts", "sms_cost_usd REAL DEFAULT 0"),
                    ("accounts", "sms_cost_cny REAL DEFAULT 0"),
                    ("accounts", "sms_verified INTEGER DEFAULT 0"),
                    ("accounts", "sms_detail TEXT DEFAULT ''"),
                    ("accounts", "codex_json TEXT DEFAULT ''"),
                    ("accounts", "codex_ready INTEGER DEFAULT 0"),
                ):
                    try:
                        conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col_def}")
                    except Exception:
                        pass
                conn.commit()
            finally:
                conn.close()

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT v FROM kv_settings WHERE k='settings'").fetchone()
                cfg = json.loads(row["v"]) if row else {}
            finally:
                conn.close()
        return {
            "proxy_pool": list(cfg.get("proxy_pool") or []),
            "concurrency": max(1, min(20, int(cfg.get("concurrency") or 3))),
            "retry_limit": max(0, min(5, int(cfg.get("retry_limit", 1)))),
            "otp_timeout": max(30, min(600, int(cfg.get("otp_timeout") or 180))),
            "poll_interval": max(1, min(30, int(cfg.get("poll_interval") or 3))),
            "request_timeout": max(10, min(180, int(cfg.get("request_timeout") or 45))),
            "browser_locale": str(cfg.get("browser_locale") or ""),
            "user_agent": str(cfg.get("user_agent") or ""),
            "sentinel_sv": str(cfg.get("sentinel_sv") or "20260219f9f6"),
            "max_pow_attempts": max(50000, min(5000000, int(cfg.get("max_pow_attempts") or 500000))),
            "clear_chats": bool(cfg.get("clear_chats", True)),
            "logout_all": bool(cfg.get("logout_all", True)),
            "link_5020_url": str(cfg.get("link_5020_url") or "http://127.0.0.1:5020"),
            "link_5020_password": str(cfg.get("link_5020_password") or ""),
            "auto_push_5020": bool(cfg.get("auto_push_5020", False)),
            "auto_recharge_5020": bool(cfg.get("auto_recharge_5020", False)),
            "link_5015_url": str(cfg.get("link_5015_url") or "http://127.0.0.1:5015"),
            "ph5_api_base": str(cfg.get("ph5_api_base") or os.getenv("PH5_API_BASE", "")).strip(),
            "auto_push_5015_after_plus": bool(cfg.get("auto_push_5015_after_plus", False)),
            "recharge_require_email_rebound": bool(cfg.get("recharge_require_email_rebound", True)),
            "recharge_require_totp_rebound": bool(cfg.get("recharge_require_totp_rebound", True)),
            "cdk_unit_cost_cny": float(cfg.get("cdk_unit_cost_cny") or 0.0),
            "link_5015_password": str(cfg.get("link_5015_password") or ""),
            "auto_push_5015": bool(cfg.get("auto_push_5015", False)),
            "auto_rebind_after_cooldown": bool(cfg.get("auto_rebind_after_cooldown", False)),
            "recharge_fill_to_success": bool(cfg.get("recharge_fill_to_success", False)),
        }

    def save_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        cfg = self.get_settings()
        if "proxy_pool" in updates:
            raw = updates["proxy_pool"]
            if isinstance(raw, str):
                items = [x.strip() for x in raw.replace(",", "\n").splitlines() if x.strip()]
            elif isinstance(raw, list):
                items = [str(x).strip() for x in raw if str(x).strip()]
            else:
                items = []
            cfg["proxy_pool"] = items
        for k, lo, hi in (
            ("concurrency", 1, 20),
            ("retry_limit", 0, 5),
            ("otp_timeout", 30, 600),
            ("poll_interval", 1, 30),
            ("request_timeout", 10, 180),
            ("max_pow_attempts", 50000, 5000000),
        ):
            if k in updates:
                try:
                    cfg[k] = max(lo, min(hi, int(updates[k])))
                except (TypeError, ValueError):
                    pass
        if "cdk_unit_cost_cny" in updates:
            try:
                cfg["cdk_unit_cost_cny"] = max(0.0, round(float(updates["cdk_unit_cost_cny"] or 0.0), 2))
            except Exception:
                pass
        for bk in (
            "clear_chats",
            "logout_all",
            "auto_push_5020",
            "auto_recharge_5020",
            "auto_push_5015",
            "auto_push_5015_after_plus",
            "recharge_require_email_rebound",
            "recharge_require_totp_rebound",
            "auto_rebind_after_cooldown",
            "recharge_fill_to_success",
        ):
            if bk in updates:
                cfg[bk] = bool(updates[bk])
        for sk in ("browser_locale", "user_agent", "sentinel_sv", "link_5020_url", "link_5015_url", "ph5_api_base"):
            if sk in updates:
                cfg[sk] = str(updates[sk] or "").strip()
        for pk in ("link_5020_password", "link_5015_password"):
            if pk in updates and str(updates[pk] or "").strip():
                cfg[pk] = str(updates[pk]).strip()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO kv_settings(k, v) VALUES('settings', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    (json.dumps(cfg, ensure_ascii=False),),
                )
                conn.commit()
            finally:
                conn.close()
        return cfg

    def import_accounts(self, pairs: list[dict[str, str]]) -> dict[str, int]:
        now = _now_iso()
        added = 0
        updated = 0
        with self._lock:
            conn = self._connect()
            try:
                for p in pairs:
                    src = p["source_email"].strip()
                    pwd = p["password"].strip()
                    totp = p["totp_secret"].strip().replace(" ", "").upper()
                    tgt = str(p.get("target_email") or "").strip()
                    url = str(p.get("target_code_url") or "").strip()
                    existing = conn.execute(
                        "SELECT id FROM accounts WHERE lower(source_email)=lower(?) OR lower(current_email)=lower(?)",
                        (src, src),
                    ).fetchone()
                    if existing:
                        conn.execute(
                            """
                            UPDATE accounts
                            SET password=?, totp_secret=?,
                                target_email=CASE WHEN ?!='' THEN ? ELSE target_email END,
                                target_code_url=CASE WHEN ?!='' THEN ? ELSE target_code_url END,
                                updated_at=?
                            WHERE id=?
                            """,
                            (pwd, totp, tgt, tgt, url, url, now, existing["id"]),
                        )
                        updated += 1
                    else:
                        aid = uuid.uuid4().hex[:24]
                        conn.execute(
                            """
                            INSERT INTO accounts(
                                id, source_email, current_email, password, totp_secret,
                                target_email, target_code_url, status, stage, created_at, updated_at
                            ) VALUES(?,?,?,?,?,?,?,'pending','待加工',?,?)
                            """,
                            (aid, src, src, pwd, totp, tgt, url, now, now),
                        )
                        added += 1
                conn.commit()
            finally:
                conn.close()
        return {"added": added, "updated": updated, "total": added + updated}

    def list_accounts(self, *, include_secrets: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM accounts ORDER BY created_at DESC, id DESC"
                ).fetchall()
            finally:
                conn.close()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["promos"] = json.loads(d.get("promos_json") or "[]")
            except Exception:
                d["promos"] = []
            if not include_secrets:
                d["has_session"] = bool(d.get("session_ready") or d.get("session_json") or d.get("session_token"))
                d["has_codex"] = bool(d.get("codex_ready") or d.get("codex_json"))
                d["has_target"] = bool(d.get("target_email") and d.get("target_code_url"))
                for sec_k in ("password", "totp_secret", "old_totp_secret", "session_json", "session_token", "access_token", "target_code_url", "logs_json", "codex_json"):
                    d.pop(sec_k, None)
            out.append(d)
        return out

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def update_account(self, account_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = _now_iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [account_id]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE accounts SET {cols} WHERE id=?", vals)
                conn.commit()
            finally:
                conn.close()

    def append_log(self, account_id: str, line: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        text = str(line or "")
        entry = f"[{ts}] {text}"
        low = text.lower()
        if any(k in low for k in ("❌", "失败", "异常", "error", "错误", "traceback")):
            level = "err"
        elif any(k in low for k in ("✅", "成功", "完成", "已获取", "已开通", "已同步")):
            level = "ok"
        elif any(k in low for k in ("⚠", "重试", "跳过", "冷却", "暂缓", "切换")):
            level = "warn"
        else:
            level = "info"
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT logs_json, current_email, source_email FROM accounts WHERE id=?", (account_id,)).fetchone()
                if not row:
                    return
                try:
                    logs = json.loads(row["logs_json"] or "[]")
                except Exception:
                    logs = []
                logs.append(entry)
                if len(logs) > 200:
                    logs = logs[-200:]
                conn.execute(
                    "UPDATE accounts SET logs_json=?, updated_at=? WHERE id=?",
                    (json.dumps(logs, ensure_ascii=False), _now_iso(), account_id),
                )
                conn.commit()
                self._log_seq += 1
                self._recent_logs.append({
                    "seq": self._log_seq,
                    "ts": ts,
                    "account_id": account_id,
                    "email": str(row["current_email"] or row["source_email"] or ""),
                    "line": text,
                    "level": level,
                })
            finally:
                conn.close()

    def get_recent_logs(self, limit: int = 80) -> list[dict[str, Any]]:
        n = max(1, min(250, int(limit or 80)))
        with self._lock:
            items = list(self._recent_logs)
        return items[-n:]

    def clear_recent_logs(self) -> None:
        with self._lock:
            self._recent_logs.clear()

    def mark_exported(self, account_ids: list[str], exported: bool = True) -> int:
        if not account_ids:
            return 0
        now = _now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cnt = 0
                for aid in account_ids:
                    if exported:
                        cur = conn.execute(
                            "UPDATE accounts SET exported_at=?, export_count=export_count+1, updated_at=? WHERE id=?",
                            (now, now, aid),
                        )
                    else:
                        cur = conn.execute(
                            "UPDATE accounts SET exported_at='', export_count=0, updated_at=? WHERE id=?",
                            (now, aid),
                        )
                    cnt += cur.rowcount
                conn.commit()
                return cnt
            finally:
                conn.close()

    def delete_accounts(self, account_ids: list[str]) -> int:
        if not account_ids:
            return 0
        with self._lock:
            conn = self._connect()
            try:
                placeholders = ",".join("?" for _ in account_ids)
                cur = conn.execute(f"DELETE FROM accounts WHERE id IN ({placeholders})", account_ids)
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def reset_status(self, account_ids: list[str]) -> int:
        if not account_ids:
            return 0
        now = _now_iso()
        with self._lock:
            conn = self._connect()
            try:
                placeholders = ",".join("?" for _ in account_ids)
                cur = conn.execute(
                    f"UPDATE accounts SET status='pending', stage='待加工', message='', updated_at=? WHERE id IN ({placeholders})",
                    [now, *account_ids],
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()


    def import_targets(self, pool: str, items: list[dict[str, str]]) -> dict[str, int]:
        pool_key = "outlook" if str(pool or "").strip().lower() == "outlook" else "icloud"
        now = _now_iso()
        added = 0
        updated = 0
        with self._lock:
            conn = self._connect()
            try:
                for it in items:
                    em = str(it.get("target_email") or "").strip()
                    url = str(it.get("target_code_url") or "").strip()
                    if not em or not url:
                        continue
                    row = conn.execute("SELECT id, status FROM target_mailboxes WHERE lower(email)=lower(?)", (em,)).fetchone()
                    if row:
                        conn.execute(
                            "UPDATE target_mailboxes SET pool=?, code_url=?, updated_at=? WHERE id=?",
                            (pool_key, url, now, row["id"]),
                        )
                        updated += 1
                    else:
                        tid = uuid.uuid4().hex[:20]
                        conn.execute(
                            "INSERT INTO target_mailboxes(id, pool, email, code_url, status, created_at, updated_at) VALUES(?,?,?,?,'available',?,?)",
                            (tid, pool_key, em, url, now, now),
                        )
                        added += 1
                conn.commit()
            finally:
                conn.close()
        return {"added": added, "updated": updated, "pool": pool_key}

    def pool_stats(self) -> dict[str, dict[str, int]]:
        stats = {
            "outlook": {"available": 0, "assigned": 0, "used": 0, "invalid": 0, "conflict": 0, "total": 0},
            "icloud": {"available": 0, "assigned": 0, "used": 0, "invalid": 0, "conflict": 0, "total": 0},
        }
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT pool, status, COUNT(*) as c FROM target_mailboxes GROUP BY pool, status").fetchall()
            finally:
                conn.close()
        for r in rows:
            p = r["pool"] if r["pool"] in stats else "icloud"
            s = r["status"]
            c = int(r["c"] or 0)
            stats[p]["total"] += c
            if s in stats[p]:
                stats[p][s] += c
        return stats

    def list_targets(self, pool: str = "") -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                if pool in {"outlook", "icloud"}:
                    rows = conn.execute(
                        "SELECT id, pool, email, status, assigned_account_id, created_at, updated_at FROM target_mailboxes WHERE pool=? ORDER BY CASE status WHEN 'available' THEN 0 WHEN 'assigned' THEN 1 ELSE 2 END, created_at DESC",
                        (pool,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, pool, email, status, assigned_account_id, created_at, updated_at FROM target_mailboxes ORDER BY CASE status WHEN 'available' THEN 0 WHEN 'assigned' THEN 1 ELSE 2 END, created_at DESC"
                    ).fetchall()
            finally:
                conn.close()
        return [dict(r) for r in rows]

    def claim_target(self, pool: str, account_id: str) -> dict[str, str] | None:
        pool_key = str(pool or "").strip().lower()
        now = _now_iso()
        with self._lock:
            conn = self._connect()
            try:
                if pool_key in {"outlook", "icloud"}:
                    row = conn.execute(
                        "SELECT id, pool, email, code_url FROM target_mailboxes WHERE pool=? AND status='available' ORDER BY created_at ASC LIMIT 1",
                        (pool_key,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT id, pool, email, code_url FROM target_mailboxes WHERE status='available' ORDER BY created_at ASC LIMIT 1"
                    ).fetchone()
                if not row:
                    return None
                conn.execute(
                    "UPDATE target_mailboxes SET status='assigned', assigned_account_id=?, updated_at=? WHERE id=?",
                    (account_id, now, row["id"]),
                )
                conn.commit()
                return {"id": row["id"], "pool": row["pool"], "email": row["email"], "code_url": row["code_url"]}
            finally:
                conn.close()

    def mark_target_status(self, email: str, status: str) -> None:
        if not email:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE target_mailboxes SET status=?, updated_at=? WHERE lower(email)=lower(?)",
                    (status, _now_iso(), email.strip()),
                )
                conn.commit()
            finally:
                conn.close()

    def delete_targets(self, target_ids: list[str]) -> int:
        if not target_ids:
            return 0
        with self._lock:
            conn = self._connect()
            try:
                ph = ",".join("?" for _ in target_ids)
                cur = conn.execute(f"DELETE FROM target_mailboxes WHERE id IN ({ph})", target_ids)
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()


    def get_target(self, target_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM target_mailboxes WHERE id=?", (target_id,)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def update_target(self, target_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = _now_iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [target_id]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE target_mailboxes SET {cols} WHERE id=?", vals)
                conn.commit()
            finally:
                conn.close()

    def list_targets_rich(self, pool: str = "", status: str = "", q: str = "") -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT t.id, t.pool, t.email, t.status, t.assigned_account_id,
                           t.expires_at, t.last_check_msg, t.created_at, t.updated_at,
                           CASE WHEN t.status = 'available' THEN '' ELSE COALESCE(a.current_email, a.source_email, '') END AS assigned_email
                    FROM target_mailboxes t
                    LEFT JOIN accounts a ON a.id = t.assigned_account_id
                    ORDER BY CASE t.status WHEN 'available' THEN 0 WHEN 'assigned' THEN 1 WHEN 'invalid' THEN 2 WHEN 'conflict' THEN 3 ELSE 4 END,
                             t.created_at DESC
                    """
                ).fetchall()
            finally:
                conn.close()
        out = []
        ql = str(q or "").strip().lower()
        for r in rows:
            d = dict(r)
            if pool in {"outlook", "icloud"} and d["pool"] != pool:
                continue
            if status and status != "all" and d["status"] != status:
                continue
            if ql and ql not in f"{d['email']} {d['assigned_email']} {d['last_check_msg']}".lower():
                continue
            out.append(d)
        return out

    def reset_targets(self, target_ids: list[str]) -> int:
        if not target_ids:
            return 0
        now = _now_iso()
        with self._lock:
            conn = self._connect()
            try:
                ph = ",".join("?" for _ in target_ids)
                cur = conn.execute(
                    f"UPDATE target_mailboxes SET status='available', assigned_account_id='', updated_at=? WHERE id IN ({ph})",
                    [now, *target_ids],
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def export_targets_raw(self, pool: str = "", only_available: bool = True, ids: list[str] | None = None) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM target_mailboxes ORDER BY created_at ASC").fetchall()
            finally:
                conn.close()
        id_set = set(ids) if ids else None
        out = []
        for r in rows:
            d = dict(r)
            if id_set is not None and d["id"] not in id_set:
                continue
            if pool in {"outlook", "icloud"} and d["pool"] != pool:
                continue
            if only_available and d["status"] != "available":
                continue
            out.append(d)
        return out


    # --- Native Half-Price CDK Pool ---
    def import_cdks(self, codes: list[str]) -> dict[str, int]:
        now = _now_iso()
        added = 0
        skipped = 0
        with self._lock:
            conn = self._connect()
            try:
                for raw in codes:
                    code = str(raw or "").strip()
                    if not code or len(code) < 6:
                        continue
                    cur = conn.execute("SELECT code FROM cdks WHERE code=?", (code,)).fetchone()
                    if cur:
                        skipped += 1
                    else:
                        conn.execute(
                            "INSERT INTO cdks(code, status, created_at, updated_at) VALUES(?, 'available', ?, ?)",
                            (code, now, now),
                        )
                        added += 1
                conn.commit()
            finally:
                conn.close()
        return {"added": added, "skipped": skipped}

    def list_cdks(self, status: str = "all", q: str = "") -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM cdks
                    ORDER BY CASE status WHEN 'available' THEN 0 WHEN 'locked' THEN 1 WHEN 'used' THEN 2 ELSE 3 END,
                             created_at DESC
                    """
                ).fetchall()
            finally:
                conn.close()
        st = str(status or "all").strip().lower()
        ql = str(q or "").strip().lower()
        out = []
        for r in rows:
            d = dict(r)
            if st and st != "all" and d["status"] != st:
                continue
            if ql and ql not in f"{d['code']} {d['assigned_email']} {d['plan_label']} {d['status_text']}".lower():
                continue
            out.append(d)
        return out

    def cdk_counts(self) -> dict[str, int]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM cdks GROUP BY status").fetchall()
            finally:
                conn.close()
        res = {"available": 0, "locked": 0, "used": 0, "invalid": 0, "total": 0}
        for r in rows:
            st = str(r["status"] or "")
            cnt = int(r["cnt"] or 0)
            if st in res:
                res[st] = cnt
            res["total"] += cnt
        return res

    def claim_cdk(self, account_id: str, email: str) -> str | None:
        now = _now_iso()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT code FROM cdks WHERE status='available' ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if not row:
                    return None
                code = str(row["code"])
                conn.execute(
                    "UPDATE cdks SET status='locked', assigned_account_id=?, assigned_email=?, updated_at=? WHERE code=?",
                    (account_id, email, now, code),
                )
                conn.commit()
                return code
            finally:
                conn.close()

    def update_cdk(self, code: str, **kwargs: Any) -> None:
        if not code or not kwargs:
            return
        allowed = {"status", "plan_label", "status_text", "assigned_account_id", "assigned_email", "order_id", "checked_at", "used_at"}
        sets = []
        vals = []
        for k, v in kwargs.items():
            if k in allowed:
                sets.append(f"{k}=?")
                vals.append(v)
        if not sets:
            return
        sets.append("updated_at=?")
        vals.append(_now_iso())
        vals.append(code.strip())
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE cdks SET {', '.join(sets)} WHERE code=?", vals)
                conn.commit()
            finally:
                conn.close()

    def release_cdk(self, code: str) -> None:
        if not code:
            return
        self.update_cdk(code, status="available", assigned_account_id="", assigned_email="")

    def delete_cdks(self, codes: list[str]) -> int:
        if not codes:
            return 0
        with self._lock:
            conn = self._connect()
            try:
                ph = ",".join("?" for _ in codes)
                cur = conn.execute(f"DELETE FROM cdks WHERE code IN ({ph})", codes)
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()
