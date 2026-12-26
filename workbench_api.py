"""REST API router for GPT BindFlow Pipeline Workbench (/api/wb/*)."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tempfile
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import requests
from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import JSONResponse, Response

from runtime_paths import ensure_fetcher_in_path

ensure_fetcher_in_path()

from workbench_db import WorkbenchDB
from workbench_engine import PipelineWorkbenchEngine


def _fallback_totp(secret: str) -> str:
    import base64
    import hashlib
    import hmac
    import struct

    padded = secret + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _current_totp_info(secret: str) -> dict[str, Any]:
    sec = str(secret or "").strip().replace(" ", "").upper()
    if not sec:
        return {"code": "", "remaining": 0}
    try:
        try:
            from src.totp import current_totp
            code = current_totp(sec)
        except Exception:
            code = _fallback_totp(sec)
        rem = 30 - (int(time.time()) % 30)
        return {"code": code, "remaining": rem}
    except Exception:
        return {"code": "", "remaining": 0}


def _parse_source_lines(text: str) -> list[dict[str, str]]:
    out = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("----")]
        if len(parts) < 3 or "@" not in parts[0]:
            continue
        out.append({"source_email": parts[0], "password": parts[1], "totp_secret": parts[2]})
    return out


def _parse_target_lines(text: str) -> list[dict[str, str]]:
    out = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("==="):
            continue
        parts = [p.strip() for p in line.split("----")]
        if len(parts) < 2 or "@" not in parts[0]:
            continue
        if len(parts) >= 4 and not parts[1].lower().startswith(("http://", "https://")):
            payload = json.dumps(
                {"email": parts[0], "password": parts[1], "client_id": parts[2], "refresh_token": parts[3]},
                ensure_ascii=False,
            )
            out.append({"target_email": parts[0], "target_code_url": "outlook://" + payload})
        else:
            out.append({"target_email": parts[0], "target_code_url": "----".join(parts[1:])})
    return out



def _format_delivery_line(acc: dict[str, Any]) -> str:
    """Format account delivery line:
    - Outlook target: new_email----gpt_password----2fa----mail_password----client_id----refresh_token
    - URL target (iCloud etc.): new_email----gpt_password----2fa----code_url
    - No target: new_email----gpt_password----2fa
    """
    base = f"{acc['current_email']}----{acc['password']}----{acc['totp_secret']}"
    cu = str(acc.get("target_code_url") or "").strip()
    if not cu:
        return base
    if cu.startswith("outlook://"):
        try:
            oc = json.loads(cu[len("outlook://"):])
            mpw = str(oc.get("password") or "").strip()
            cid = str(oc.get("client_id") or "").strip()
            rt = str(oc.get("refresh_token") or "").strip()
            return f"{base}----{mpw}----{cid}----{rt}"
        except Exception:
            return base
    return f"{base}----{cu}"



def _is_plus_account(a: dict[str, Any]) -> bool:
    return str(a.get("plan_type") or "").lower() == "plus" or str(a.get("recharge_status") or "").lower() == "success"


def _is_sms_done(a: dict[str, Any]) -> bool:
    return bool(int(a.get("sms_verified") or 0)) or ("已接码" in str(a.get("sms_status") or ""))


def _is_ship_ready(a: dict[str, Any]) -> bool:
    return bool(int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0) and _is_plus_account(a) and _is_sms_done(a))


def _has_plus_promo(a: dict[str, Any]) -> bool:
    return any(str(p.get("plan") or "").lower() == "plus" for p in (a.get("promos") or []))


def _classify_failure(a: dict[str, Any]) -> dict[str, Any]:
    """Classify rebind/pipeline failure reason and extract 24h cooldown unlock timestamp (epoch ms)."""
    if str(a.get("status") or "").lower() != "failed":
        return {"fail_tag": "", "fail_label": "", "cooldown_until_ms": None, "cooldown_ready": False}
    msg = str(a.get("message") or "")
    low = msg.lower()
    if "暂缓 24 小时" in msg or ("24 小时" in msg and "电子邮箱" in msg):
        unlock_ms: int | None = None
        m = re.search(r"param['\"]?\s*[:=]\s*['\"]?(\d{13})", msg)
        if m:
            try:
                unlock_ms = int(m.group(1))
            except Exception:
                unlock_ms = None
        if not unlock_ms:
            upd = str(a.get("updated_at") or "").strip()
            if upd:
                try:
                    from datetime import datetime, timezone
                    dt = datetime.fromisoformat(upd.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    unlock_ms = int((dt.timestamp() + 86400) * 1000)
                except Exception:
                    unlock_ms = None
        now_ms = int(time.time() * 1000)
        if unlock_ms and unlock_ms <= now_ms:
            return {"fail_tag": "cooldown_ready", "fail_label": "冷却已到期", "cooldown_until_ms": unlock_ms, "cooldown_ready": True}
        return {"fail_tag": "cooldown", "fail_label": "24h冷却中", "cooldown_until_ms": unlock_ms, "cooldown_ready": False}
    if int(a.get("email_rebound") or 0) == 1 and not int(a.get("totp_rebound") or 0):
        return {"fail_tag": "need_2fa", "fail_label": "仅缺2FA", "cooldown_until_ms": None, "cooldown_ready": False}
    if any(k in low for k in (
        "http 403", "403", "cloudflare", "安全校验拦截",
        "ssl_connect", "ssl_error", "connection closed", "connection reset",
        "网络/代理请求失败", "proxy", "timed out", "timeout", "curl:",
    )):
        return {"fail_tag": "proxy_403", "fail_label": "代理/403", "cooldown_until_ms": None, "cooldown_ready": False}
    if "email_otp_verification" in low or "recent login required" in low or "/email-verification" in low:
        return {"fail_tag": "email_otp", "fail_label": "需原邮验证", "cooldown_until_ms": None, "cooldown_ready": False}
    return {"fail_tag": "other", "fail_label": "其他异常", "cooldown_until_ms": None, "cooldown_ready": False}


def _classify_stage(a: dict[str, Any]) -> str:
    """Strict mutually-exclusive funnel (each stage owns its own retries):
    1. stage_ship_ready: Rebound email + Rebound 2FA + Plus + SMS verified (真·可出货成品)
    2. stage_plus_sms:   Already Plus, waiting for SMS verification (or email/2FA rebind)
    3. stage_eligible:   Rebound & session ready, has promo offer (incl. recharge_failed so it stays visible!)
    4. stage_failed:     Rebind/login stage failed (status=='failed') or non-eligible recharge_failed
    5. stage_prep:       Not yet finished email+2FA+Session
    6. stage_ineligible: Rebound & session ready, no promo offer (plain Free)
    """
    if _is_ship_ready(a):
        return "stage_ship_ready"
    if _is_plus_account(a):
        return "stage_plus_sms"
    is_ready = bool(int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0) and int(a.get("session_ready") or 0))
    if is_ready and a.get("status") != "failed" and a.get("promos"):
        return "stage_eligible"
    if a.get("status") == "failed" or str(a.get("recharge_status") or "").lower() == "failed":
        return "stage_failed"
    if not is_ready:
        return "stage_prep"
    return "stage_ineligible"

def create_workbench_router(db: WorkbenchDB, engine: PipelineWorkbenchEngine, chain_mgr: Any = None) -> APIRouter:
    router = APIRouter(prefix="/api/wb", tags=["workbench"])

    @router.get("/overview")
    def overview():
        accs = db.list_accounts(include_secrets=False)
        cfg = db.get_settings()
        total = len(accs)
        finished = sum(
            1 for a in accs
            if int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0) and int(a.get("session_ready") or 0)
        )
        pending = sum(1 for a in accs if a.get("status") == "pending")
        running = sum(1 for a in accs if a.get("status") == "running")
        failed = sum(1 for a in accs if a.get("status") == "failed")
        email_done = sum(1 for a in accs if int(a.get("email_rebound") or 0))
        totp_done = sum(1 for a in accs if int(a.get("totp_rebound") or 0))
        rebound_both = sum(1 for a in accs if int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0))
        rebound_both_promo = sum(
            1 for a in accs
            if int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0)
            and not _is_plus_account(a) and _has_plus_promo(a)
        )
        sess_done = sum(1 for a in accs if int(a.get("session_ready") or 0))
        unexported_finished = sum(
            1 for a in accs
            if int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0) and int(a.get("session_ready") or 0)
            and not a.get("exported_at")
        )
        unit_cost_cfg = float(cfg.get("cdk_unit_cost_cny") or 0.0)
        st_counts = {"stage_prep": 0, "stage_eligible": 0, "stage_plus_sms": 0, "stage_ship_ready": 0, "stage_ineligible": 0, "stage_failed": 0}
        total_plus_cny = 0.0
        total_sms_usd = 0.0
        total_sms_cny = 0.0
        sms_cost_cnt = 0
        plus_cnt = 0
        for a in accs:
            sk = _classify_stage(a)
            st_counts[sk] = st_counts.get(sk, 0) + 1
            is_p = str(a.get("plan_type") or "").lower() == "plus" or str(a.get("recharge_status") or "").lower() == "success"
            if is_p:
                plus_cnt += 1
                pc = float(a.get("plus_cost_cny") or 0.0) or unit_cost_cfg
                total_plus_cny += pc
            sc_i = float(a.get("sms_cost_cny") or 0.0)
            su_i = float(a.get("sms_cost_usd") or 0.0)
            total_sms_cny += sc_i
            total_sms_usd += su_i
            if sc_i > 0 or su_i > 0:
                sms_cost_cnt += 1
        ship_ready_unexported = sum(1 for a in accs if _classify_stage(a) == "stage_ship_ready" and not a.get("exported_at"))
        unexported_all = ship_ready_unexported
        plus_unexported = sum(1 for a in accs if _is_plus_account(a) and not a.get("exported_at"))
        plus_exported = sum(1 for a in accs if _is_plus_account(a) and a.get("exported_at"))
        plus_sms_no_rebind = sum(
            1 for a in accs
            if _is_plus_account(a) and _is_sms_done(a) and not (int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0))
        )
        recharge_failed = sum(1 for a in accs if not _is_plus_account(a) and str(a.get("recharge_status") or "").lower() == "failed")
        eligible_pending = sum(
            1 for a in accs
            if _classify_stage(a) == "stage_eligible" and str(a.get("recharge_status") or "").lower() != "failed"
        )
        eligible_failed = sum(
            1 for a in accs
            if _classify_stage(a) == "stage_eligible" and str(a.get("recharge_status") or "").lower() == "failed"
        )
        plus_queue_cnt = sum(1 for a in accs if str(a.get("recharge_status") or "").lower() in {"queued", "running"})
        sms_done = sum(1 for a in accs if _is_sms_done(a))
        sms_pending = sum(1 for a in accs if _is_plus_account(a) and not _is_sms_done(a))
        st_counts["stage_plus"] = st_counts["stage_plus_sms"] + st_counts["stage_ship_ready"]
        fail_counts = {
            "fail_cooldown": 0,
            "fail_cooldown_ready": 0,
            "fail_email_otp": 0,
            "fail_proxy_403": 0,
            "fail_need_2fa": 0,
            "fail_other": 0,
        }
        for a in accs:
            fi = _classify_failure(a)
            ft = fi["fail_tag"]
            if ft:
                fk = f"fail_{ft}"
                if fk in fail_counts:
                    fail_counts[fk] += 1
        return {
            "ok": True,
            "counts": {
                "total": total,
                "pending": pending,
                "running": running,
                "finished": finished,
                "unexported_finished": unexported_finished,
                "unexported_all": unexported_all,
                "plus_unexported": plus_unexported,
                "ship_ready_unexported": ship_ready_unexported,
                "plus_exported": plus_exported,
                "plus_sms_no_rebind": plus_sms_no_rebind,
                "recharge_failed": recharge_failed,
                "eligible_pending": eligible_pending,
                "eligible_failed": eligible_failed,
                "plus_queue": plus_queue_cnt,
                "total_plus_cny": round(total_plus_cny, 2),
                "total_sms_usd": round(total_sms_usd, 2),
                "total_sms_cny": round(total_sms_cny, 2),
                "avg_sms_cny": round(total_sms_cny / sms_cost_cnt, 2) if sms_cost_cnt > 0 else 0.0,
                "total_cost_cny": round(total_plus_cny + total_sms_cny, 2),
                "avg_cost_cny": round((total_plus_cny + total_sms_cny) / plus_cnt, 2) if plus_cnt > 0 else 0.0,
                "sms_done": sms_done,
                "sms_pending": sms_pending,
                "failed": failed,
                "email_done": email_done,
                "totp_done": totp_done,
                "rebound_both": rebound_both,
                "rebound_both_promo": rebound_both_promo,
                "session_done": sess_done,
                "promo_hit": sum(1 for a in accs if a.get("promos")),
                "plus_done": st_counts["stage_plus"],
                **st_counts,
                **fail_counts,
                "partial": max(0, total - pending - finished - failed),
            },
            "pipeline": engine.status(),
            "proxy_count": len(cfg.get("proxy_pool") or []),
            "pools": db.pool_stats(),
            "cdks": db.cdk_counts(),
            "recharge": engine.recharge_status(),
            "recent_logs": db.get_recent_logs(80),
        }

    @router.post("/logs/clear")
    def clear_recent_logs():
        db.clear_recent_logs()
        return {"ok": True}

    @router.get("/accounts")
    def list_accounts(filter: str = "all", q: str = ""):
        accs = db.list_accounts(include_secrets=False)
        flt = str(filter or "all").strip().lower()
        query = str(q or "").strip().lower()
        res = []
        for a in accs:
            is_fin = bool(
                int(a.get("email_rebound") or 0)
                and int(a.get("totp_rebound") or 0)
                and int(a.get("session_ready") or 0)
            )
            sk = _classify_stage(a)
            a["pipeline_stage"] = sk
            fi = _classify_failure(a)
            a["fail_tag"] = fi["fail_tag"]
            a["fail_label"] = fi["fail_label"]
            a["cooldown_until_ms"] = fi["cooldown_until_ms"]
            a["cooldown_ready"] = fi["cooldown_ready"]
            cfg_u = float(db.get_settings().get("cdk_unit_cost_cny") or 0.0)
            is_p_row = str(a.get("plan_type") or "").lower() == "plus" or str(a.get("recharge_status") or "").lower() == "success"
            eff_plus_cny = (float(a.get("plus_cost_cny") or 0.0) or cfg_u) if is_p_row else 0.0
            eff_sms_cny = float(a.get("sms_cost_cny") or 0.0)
            a["eff_plus_cost_cny"] = round(eff_plus_cny, 2)
            a["eff_sms_cost_cny"] = round(eff_sms_cny, 2)
            a["eff_total_cost_cny"] = round(eff_plus_cny + eff_sms_cny, 2)
            if flt in {"stage_plus", "plus_all"}:
                if sk not in {"stage_plus_sms", "stage_ship_ready"}:
                    continue
            elif flt in {"ship_ready_unexported", "plus_verified_unexported"}:
                if sk != "stage_ship_ready" or a.get("exported_at"):
                    continue
            elif flt == "plus_sms_pending":
                if not (_is_plus_account(a) and not _is_sms_done(a)):
                    continue
            elif flt == "plus_sms_no_rebind":
                if not (_is_plus_account(a) and _is_sms_done(a) and not (int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0))):
                    continue
            elif flt == "eligible_pending":
                if not (sk == "stage_eligible" and str(a.get("recharge_status") or "").lower() != "failed"):
                    continue
            elif flt == "recharge_failed":
                if not (not _is_plus_account(a) and str(a.get("recharge_status") or "").lower() == "failed"):
                    continue
            elif flt == "plus_queue":
                if str(a.get("recharge_status") or "").lower() not in {"queued", "running"}:
                    continue
            elif flt == "plus_unexported":
                if sk not in {"stage_plus_sms", "stage_ship_ready"} or a.get("exported_at"):
                    continue
            elif flt == "plus_exported":
                if sk not in {"stage_plus_sms", "stage_ship_ready"} or not a.get("exported_at"):
                    continue
            elif flt in {"stage_prep", "stage_eligible", "stage_plus_sms", "stage_ship_ready", "stage_ineligible", "stage_failed"}:
                if sk != flt:
                    continue
            elif flt in {"fail_cooldown", "fail_cooldown_ready", "fail_email_otp", "fail_proxy_403", "fail_need_2fa", "fail_other"}:
                if f"fail_{fi['fail_tag']}" != flt:
                    continue
            elif flt == "sms_done":
                if not _is_sms_done(a):
                    continue
            elif flt == "sms_pending":
                if not (_is_plus_account(a) and not _is_sms_done(a)):
                    continue
            elif flt == "unexported_ready":
                if a.get("exported_at") or sk not in {"stage_eligible", "stage_plus", "stage_ineligible"}:
                    continue
            elif flt == "pending" and a.get("status") != "pending":
                continue
            elif flt == "finished" and not is_fin:
                continue
            elif flt == "email_done" and not int(a.get("email_rebound") or 0):
                continue
            elif flt == "rebound_both" and not (int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0)):
                continue
            elif flt == "rebound_both_promo" and not (
                int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0)
                and not _is_plus_account(a) and _has_plus_promo(a)
            ):
                continue
            elif flt == "totp_done" and not int(a.get("totp_rebound") or 0):
                continue
            elif flt == "session_done" and not int(a.get("session_ready") or 0):
                continue
            elif flt == "plus_done" and str(a.get("plan_type") or "").lower() != "plus":
                continue
            elif flt == "has_promo" and not a.get("promos"):
                continue
            elif flt == "failed" and a.get("status") != "failed":
                continue
            elif flt == "unexported" and (not is_fin or bool(a.get("exported_at"))):
                continue
            if query:
                hay = " ".join(
                    str(a.get(k) or "") for k in ("source_email", "current_email", "target_email", "stage", "message", "note", "plan_type")
                ).lower()
                if query not in hay:
                    continue
            a["is_finished"] = is_fin
            res.append(a)
        return {"ok": True, "accounts": res, "total": len(res)}

    @router.post("/accounts/import")
    def import_accounts(payload: dict[str, Any] = Body(...)):
        sources = _parse_source_lines(str(payload.get("source_text") or ""))
        targets = _parse_target_lines(str(payload.get("target_text") or ""))
        if not sources:
            raise HTTPException(status_code=400, detail="请至少输入 1 条有效源账号（格式：邮箱----密码----2FA密钥）")
        if targets and len(targets) != len(sources):
            raise HTTPException(
                status_code=400,
                detail=f"源账号（{len(sources)} 行）与目标邮箱（{len(targets)} 行）数量不一致，请核对后提交",
            )
        pairs = []
        for idx, s in enumerate(sources):
            item = dict(s)
            if idx < len(targets):
                item["target_email"] = targets[idx]["target_email"]
                item["target_code_url"] = targets[idx]["target_code_url"]
            pairs.append(item)
        stat = db.import_accounts(pairs)
        return {"ok": True, **stat}

    @router.post("/pipeline/start")
    def start_pipeline(payload: dict[str, Any] = Body(...)):
        mode = str(payload.get("mode") or "full").strip().lower()
        ids = payload.get("account_ids")
        if not isinstance(ids, list) or not ids:
            accs = db.list_accounts(include_secrets=False)
            if mode == "full":
                ids = [
                    a["id"] for a in accs
                    if not (int(a.get("email_rebound") or 0) and int(a.get("totp_rebound") or 0) and int(a.get("session_ready") or 0))
                ]
            elif mode == "email_only":
                ids = [a["id"] for a in accs if not int(a.get("email_rebound") or 0)]
            elif mode == "totp_only":
                ids = [a["id"] for a in accs if not int(a.get("totp_rebound") or 0)]
            elif mode == "probe_only":
                ids = [a["id"] for a in accs if a.get("has_session")]
            else:
                ids = [a["id"] for a in accs if not int(a.get("session_ready") or 0)]
        conc = payload.get("concurrency")
        target_pool = str(payload.get("target_pool") or "auto").strip().lower()
        try:
            st = engine.start([str(x) for x in ids], mode=mode, concurrency=conc, target_pool=target_pool)
            return {"ok": True, "pipeline": st}
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/pipeline/stop")
    def stop_pipeline():
        return {"ok": True, "pipeline": engine.stop()}

    @router.post("/pipeline/clear-queue")
    def clear_pipeline_queue():
        return {"ok": True, "pipeline": engine.clear_queue()}

    @router.get("/accounts/{account_id}/material")
    def get_material(account_id: str):
        acc = db.get_account(account_id)
        if not acc:
            raise HTTPException(status_code=404, detail="账号不存在")
        totp_info = _current_totp_info(acc.get("totp_secret") or "")
        try:
            logs = json.loads(acc.get("logs_json") or "[]")
        except Exception:
            logs = []
        cred_line = f"{acc['current_email']}----{acc['password']}----{acc['totp_secret']}"
        full_line = _format_delivery_line(acc)
        return {
            "ok": True,
            "account": {
                "id": acc["id"],
                "source_email": acc["source_email"],
                "current_email": acc["current_email"],
                "password": acc["password"],
                "totp_secret": acc["totp_secret"],
                "old_totp_secret": acc.get("old_totp_secret") or "",
                "target_email": acc.get("target_email") or "",
                "target_code_url": acc.get("target_code_url") or "",
                "email_rebound": bool(acc.get("email_rebound")),
                "totp_rebound": bool(acc.get("totp_rebound")),
                "session_ready": bool(acc.get("session_ready")),
                "plan_type": acc.get("plan_type") or "",
                "promos": json.loads(acc.get("promos_json") or "[]") if acc.get("promos_json") else [],
                "promo_summary": acc.get("promo_summary") or "",
                "promo_checked_at": acc.get("promo_checked_at") or "",
                "session_expires": acc.get("session_expires") or "",
                "totp_code": totp_info["code"],
                "totp_remaining": totp_info["remaining"],
                "credential_line": cred_line,
                "full_line": full_line,
                "session_json": acc.get("session_json") or "",
                "codex_json": acc.get("codex_json") or "",
                "session_token": acc.get("session_token") or "",
                "access_token": acc.get("access_token") or "",
                "logs": logs,
            },
        }

    @router.post("/accounts/export")
    def export_accounts(payload: dict[str, Any] = Body(...)):
        fmt = str(payload.get("format") or "credentials").strip().lower()
        ids = payload.get("account_ids")
        only_unexported = bool(payload.get("only_unexported", False))
        only_verified_plus = bool(payload.get("only_verified_plus", False))
        only_plus = bool(payload.get("only_plus", False))
        limit = int(payload.get("limit") or 0)
        ship_note = str(payload.get("note") or "").strip()[:200]
        mark_exported = bool(payload.get("mark_exported", True))
        all_accs = db.list_accounts(include_secrets=True)
        id_set = set(str(x) for x in ids) if isinstance(ids, list) and ids else None
        rows = []
        for a in all_accs:
            if id_set is not None and a["id"] not in id_set:
                continue
            if only_unexported and a.get("exported_at"):
                continue
            if only_verified_plus and not _is_ship_ready(a):
                continue
            if only_plus and not (str(a.get("plan_type") or "").lower() == "plus" or str(a.get("recharge_status") or "").lower() == "success"):
                continue
            rows.append(a)
        if limit > 0:
            rows = rows[:limit]
        lines = []
        exported_ids = []
        for a in rows:
            if fmt == "credentials":
                lines.append(f"{a['current_email']}----{a['password']}----{a['totp_secret']}")
                exported_ids.append(a["id"])
            elif fmt in {"full_with_url", "full_delivery"}:
                lines.append(_format_delivery_line(a))
                exported_ids.append(a["id"])
            elif fmt == "access_token":
                if a.get("access_token"):
                    lines.append(a["access_token"])
                    exported_ids.append(a["id"])
            elif fmt == "session_token":
                if a.get("session_token"):
                    lines.append(a["session_token"])
                    exported_ids.append(a["id"])
            elif fmt == "session_json":
                if a.get("session_json"):
                    lines.append(a["session_json"])
                    exported_ids.append(a["id"])
            elif fmt == "codex_json":
                if a.get("codex_json"):
                    lines.append(" ".join(a["codex_json"].split()))
                    exported_ids.append(a["id"])
        if mark_exported and exported_ids:
            db.mark_exported(exported_ids, exported=True)
        if ship_note and exported_ids:
            for eid in exported_ids:
                db.update_account(eid, note=ship_note)
        return {
            "ok": True,
            "count": len(lines),
            "content": "\n".join(lines),
            "marked": len(exported_ids) if mark_exported else 0,
        }

    @router.post("/accounts/mark-exported")
    def mark_exported(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("account_ids") or [])]
        exported = bool(payload.get("exported", True))
        return {"ok": True, "count": db.mark_exported(ids, exported=exported)}

    @router.post("/accounts/delete")
    def delete_accounts(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("account_ids") or [])]
        return {"ok": True, "count": db.delete_accounts(ids)}

    @router.post("/accounts/reset")
    def reset_accounts(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("account_ids") or [])]
        return {"ok": True, "count": db.reset_status(ids)}

    def _safe_settings(cfg: dict[str, Any]) -> dict[str, Any]:
        out = dict(cfg)
        out["link_5020_password_set"] = bool(str(out.get("link_5020_password") or "").strip())
        out["link_5015_password_set"] = bool(str(out.get("link_5015_password") or "").strip())
        out["link_5020_password"] = ""
        out["link_5015_password"] = ""
        return out

    @router.get("/settings")
    def get_settings():
        return {"ok": True, "settings": _safe_settings(db.get_settings())}

    @router.post("/settings")
    def save_settings(payload: dict[str, Any] = Body(...)):
        p = dict(payload or {})
        if not str(p.get("link_5020_password") or "").strip():
            p.pop("link_5020_password", None)
        if not str(p.get("link_5015_password") or "").strip():
            p.pop("link_5015_password", None)
        return {"ok": True, "settings": _safe_settings(db.save_settings(p))}

    @router.post("/proxies/probe")
    def probe_proxies():
        cfg = db.get_settings()
        proxies = list(cfg.get("proxy_pool") or [])
        if not proxies:
            return {"ok": True, "total": 0, "healthy": 0, "items": []}

        def _check(p: str) -> dict[str, Any]:
            t0 = time.monotonic()
            s = requests.Session()
            try:
                r = s.get("http://ip-api.com/json?fields=status,countryCode,city,query", proxies={"http": p, "https": p}, timeout=6)
                ms = int((time.monotonic() - t0) * 1000)
                if r.status_code == 200:
                    d = r.json()
                    if d.get("status") == "success":
                        return {"proxy": p, "ok": True, "ms": ms, "ip": d.get("query", ""), "country": d.get("countryCode", ""), "city": d.get("city", "")}
                return {"proxy": p, "ok": False, "ms": ms, "error": f"HTTP {r.status_code}"}
            except Exception as e:
                return {"proxy": p, "ok": False, "ms": int((time.monotonic() - t0) * 1000), "error": type(e).__name__}
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=min(10, len(proxies))) as pool:
            items = list(pool.map(_check, proxies))
        healthy = sum(1 for x in items if x["ok"])
        return {"ok": True, "total": len(items), "healthy": healthy, "items": items}


    @router.get("/targets")
    def list_targets(pool: str = "", status: str = "all", q: str = ""):
        return {
            "ok": True,
            "pools": db.pool_stats(),
            "items": db.list_targets_rich(pool.strip().lower(), status.strip().lower(), q.strip()),
        }

    @router.post("/targets/import")
    def import_targets(payload: dict[str, Any] = Body(...)):
        pool = str(payload.get("pool") or "").strip().lower()
        items = _parse_target_lines(str(payload.get("text") or ""))
        if not items:
            raise HTTPException(status_code=400, detail="未识别到有效目标邮箱，请检查格式")
        if pool not in {"outlook", "icloud"}:
            # Auto-detect from first item
            pool = "outlook" if items[0]["target_code_url"].startswith("outlook://") else "icloud"
        res = db.import_targets(pool, items)
        return {"ok": True, **res, "pools": db.pool_stats()}

    @router.post("/targets/delete")
    def delete_targets(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("ids") or [])]
        cnt = db.delete_targets(ids)
        return {"ok": True, "count": cnt, "pools": db.pool_stats()}


    @router.post("/targets/reset")
    def reset_targets(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("ids") or [])]
        cnt = db.reset_targets(ids)
        return {"ok": True, "count": cnt, "pools": db.pool_stats()}

    @router.post("/targets/export")
    def export_targets(payload: dict[str, Any] = Body(...)):
        pool = str(payload.get("pool") or "").strip().lower()
        only_avail = bool(payload.get("only_available", True))
        ids = payload.get("ids")
        id_list = [str(x) for x in ids] if isinstance(ids, list) and ids else None
        rows = db.export_targets_raw(pool=pool, only_available=only_avail, ids=id_list)
        lines = []
        for r in rows:
            cu = str(r.get("code_url") or "")
            if cu.startswith("outlook://"):
                try:
                    oc = json.loads(cu[len("outlook://"):])
                    lines.append(f"{oc.get('email') or r['email']}----{oc.get('password') or ''}----{oc.get('client_id') or ''}----{oc.get('refresh_token') or ''}")
                except Exception:
                    continue
            else:
                lines.append(f"{r['email']}----{cu}")
        return {"ok": True, "count": len(lines), "content": "\n".join(lines)}

    @router.post("/targets/probe")
    def probe_targets(payload: dict[str, Any] = Body(default={})):
        from workbench_engine import OutlookOtpProvider, _normalize_target_code_url
        pool = str((payload or {}).get("pool") or "").strip().lower()
        ids = (payload or {}).get("ids")
        id_list = [str(x) for x in ids] if isinstance(ids, list) and ids else None
        rows = db.export_targets_raw(pool=pool, only_available=False, ids=id_list)

        def _check_one(r: dict[str, Any]) -> dict[str, Any]:
            tid = r["id"]
            em = r["email"]
            cu = str(r.get("code_url") or "")
            t0 = time.monotonic()
            try:
                if cu.startswith("outlook://"):
                    oc = json.loads(cu[len("outlook://"):])
                    prov = OutlookOtpProvider(
                        email=oc.get("email") or em,
                        client_id=oc.get("client_id") or "",
                        refresh_token=oc.get("refresh_token") or "",
                    )
                    ok_mode = ""
                    for m_name, sc in (
                        ("IMAP", "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"),
                        ("Graph", "https://graph.microsoft.com/Mail.Read offline_access"),
                    ):
                        try:
                            if prov._get_token(sc):
                                ok_mode = m_name
                                break
                        except Exception:
                            continue
                    ms = int((time.monotonic() - t0) * 1000)
                    if ok_mode:
                        msg = f"OAuth2({ok_mode}) 正常 · {ms}ms"
                        upd = {"last_check_msg": msg}
                        if r["status"] == "invalid":
                            upd["status"] = "available"
                        db.update_target(tid, **upd)
                        return {"id": tid, "email": em, "ok": True, "msg": msg}
                    db.update_target(tid, status="invalid", last_check_msg="OAuth2 令牌失效/过期")
                    return {"id": tid, "email": em, "ok": False, "msg": "OAuth2 令牌失效"}
                else:
                    eff = _normalize_target_code_url(cu, em)
                    resp = requests.get(eff, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"}, timeout=10)
                    ms = int((time.monotonic() - t0) * 1000)
                    if resp.status_code == 200:
                        try:
                            jd = resp.json()
                        except Exception:
                            jd = {}
                        data_obj = jd.get("data") if isinstance(jd, dict) and isinstance(jd.get("data"), dict) else jd
                        exp = str((data_obj or {}).get("expiresAt") or "")[:10]
                        share_st = str((data_obj or {}).get("shareStatus") or "active").lower()
                        if share_st in {"revoked", "expired", "disabled"} or jd.get("ok") is False:
                            db.update_target(tid, status="invalid", expires_at=exp, last_check_msg=f"链接已失效 ({share_st})")
                            return {"id": tid, "email": em, "ok": False, "msg": f"链接已失效 ({share_st})"}
                        msg = f"有效" + (f"至 {exp}" if exp else "") + f" · {ms}ms"
                        upd = {"last_check_msg": msg, "expires_at": exp}
                        if r["status"] == "invalid":
                            upd["status"] = "available"
                        db.update_target(tid, **upd)
                        return {"id": tid, "email": em, "ok": True, "msg": msg, "expires_at": exp}
                    db.update_target(tid, status="invalid", last_check_msg=f"HTTP {resp.status_code}")
                    return {"id": tid, "email": em, "ok": False, "msg": f"HTTP {resp.status_code}"}
            except Exception as exc:
                msg = f"异常: {type(exc).__name__}"
                db.update_target(tid, status="invalid", last_check_msg=msg)
                return {"id": tid, "email": em, "ok": False, "msg": msg}

        if not rows:
            return {"ok": True, "total": 0, "healthy": 0, "invalid": 0, "pools": db.pool_stats()}
        with ThreadPoolExecutor(max_workers=min(10, len(rows))) as ex:
            results = list(ex.map(_check_one, rows))
        healthy = sum(1 for x in results if x["ok"])
        return {
            "ok": True,
            "total": len(results),
            "healthy": healthy,
            "invalid": len(results) - healthy,
            "pools": db.pool_stats(),
        }

    @router.get("/targets/{target_id}/inbox")
    def read_target_inbox(target_id: str):
        import re, imaplib, email as py_email
        from email.header import decode_header
        from workbench_engine import OutlookOtpProvider, _normalize_target_code_url

        r = db.get_target(target_id)
        if not r:
            raise HTTPException(status_code=404, detail="目标邮箱不存在")
        em = r["email"]
        cu = str(r.get("code_url") or "")
        messages: list[dict[str, str]] = []
        latest_code = ""

        def _find_code(text: str) -> str:
            m = re.search(r"(?<!\d)(\d{6})(?!\d)", text or "")
            return m.group(1) if m else ""

        if cu.startswith("outlook://"):
            oc = json.loads(cu[len("outlook://"):])
            prov = OutlookOtpProvider(
                email=oc.get("email") or em,
                client_id=oc.get("client_id") or "",
                refresh_token=oc.get("refresh_token") or "",
            )
            token = ""
            try:
                token = prov._get_token("https://outlook.office.com/IMAP.AccessAsUser.All offline_access")
            except Exception:
                token = ""
            if not token:
                raise HTTPException(status_code=400, detail="Outlook OAuth2 鉴权失败，令牌可能已过期")
            auth_str = f"user={prov.email}\x01auth=Bearer {token}\x01\x01".encode("utf-8")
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
                        for mid in reversed(data[0].split()[-5:]):
                            typ, mdata = conn.fetch(mid, "(RFC822)")
                            if typ != "OK" or not mdata or not mdata[0] or not isinstance(mdata[0][1], (bytes, bytearray)):
                                continue
                            msg = py_email.message_from_bytes(mdata[0][1])
                            subj = "".join(
                                (p.decode(enc or "utf-8", "replace") if isinstance(p, bytes) else str(p))
                                for p, enc in decode_header(msg.get("Subject") or "")
                            )
                            frm = str(msg.get("From") or "")
                            dt = str(msg.get("Date") or "")
                            body = ""
                            if msg.is_multipart():
                                for part in msg.walk():
                                    if part.get_content_type() == "text/plain":
                                        pl = part.get_payload(decode=True)
                                        if pl:
                                            body = pl.decode(part.get_content_charset() or "utf-8", "replace")
                                            break
                                if not body:
                                    for part in msg.walk():
                                        if part.get_content_type() == "text/html":
                                            pl = part.get_payload(decode=True)
                                            if pl:
                                                body = re.sub(r"<[^>]+>", " ", pl.decode(part.get_content_charset() or "utf-8", "replace"))
                                                break
                            else:
                                pl = msg.get_payload(decode=True)
                                if pl:
                                    body = re.sub(r"<[^>]+>", " ", pl.decode(msg.get_content_charset() or "utf-8", "replace"))
                            body = re.sub(r"\s+", " ", body).strip()[:400]
                            code = _find_code(subj) or _find_code(body)
                            if code and not latest_code:
                                latest_code = code
                            messages.append({"folder": folder, "subject": subj, "from": frm, "date": dt, "preview": body, "code": code})
                    except Exception:
                        continue
            finally:
                try:
                    conn.logout()
                except Exception:
                    pass
        else:
            eff = _normalize_target_code_url(cu, em)
            resp = requests.get(eff, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"}, timeout=12)
            if resp.status_code != 200:
                raise HTTPException(status_code=400, detail=f"拉取收件箱失败 (HTTP {resp.status_code})")
            try:
                jd = resp.json()
            except Exception:
                txt = resp.text[:400]
                code = _find_code(txt)
                return {"ok": True, "email": em, "latest_code": code, "messages": [{"folder": "API", "subject": "原始返回", "from": "", "date": "", "preview": txt, "code": code}]}
            data_obj = jd.get("data") if isinstance(jd, dict) and isinstance(jd.get("data"), dict) else jd
            if isinstance(data_obj, dict) and data_obj.get("expiresAt"):
                db.update_target(target_id, expires_at=str(data_obj.get("expiresAt"))[:10])
            emails_list = (data_obj or {}).get("emails") if isinstance(data_obj, dict) else None
            if isinstance(emails_list, list):
                for item in emails_list[:8]:
                    if not isinstance(item, dict):
                        continue
                    subj = str(item.get("subject") or "")
                    frm = str(item.get("from") or item.get("sender") or "")
                    dt = str(item.get("receivedAt") or item.get("createdAt") or item.get("date") or "")
                    raw_b = str(item.get("text") or item.get("body") or item.get("html") or item.get("preview") or "")
                    body = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw_b)).strip()[:400]
                    code = str(item.get("code") or "") or _find_code(subj) or _find_code(body)
                    if code and not latest_code:
                        latest_code = code
                    messages.append({"folder": "iCloud", "subject": subj, "from": frm, "date": dt, "preview": body, "code": code})
            elif isinstance(jd, dict) and jd.get("code"):
                latest_code = str(jd.get("code"))
                messages.append({"folder": "API", "subject": "验证码", "from": "", "date": "", "preview": f"code={latest_code}", "code": latest_code})

        return {"ok": True, "email": em, "latest_code": latest_code, "messages": messages}

    @router.post("/accounts/push")
    def push_accounts(payload: dict[str, Any] = Body(...)):
        ids = [str(x) for x in (payload.get("account_ids") or [])]
        service = str(payload.get("service") or "5020").strip()
        auto_recharge = bool(payload.get("auto_recharge", False))
        auto_submit = bool(payload.get("auto_submit", True))
        if service not in {"5020", "5015"}:
            raise HTTPException(status_code=400, detail="service 必须是 5020 或 5015")
        if not ids:
            raise HTTPException(status_code=400, detail="请先勾选要推送的账号")
        res = engine.push_accounts(ids, service, auto_recharge=auto_recharge, auto_submit=auto_submit)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error") or "推送失败")
        return res

    @router.post("/accounts/{account_id}/note")
    def update_account_note(account_id: str, payload: dict[str, Any] = Body(...)):
        acc = db.get_account(account_id)
        if not acc:
            raise HTTPException(status_code=404, detail="账号不存在")
        note = str(payload.get("note") or "").strip()[:300]
        db.update_account(account_id, note=note)
        return {"ok": True, "id": account_id, "note": note}

    @router.post("/accounts/{account_id}/refresh-session")
    def refresh_account_session_1s(account_id: str):
        res = engine.refresh_session_1s(account_id)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error") or "刷新失败")
        return res

    @router.get("/targets/{target_id}/raw")
    def get_target_raw(target_id: str):
        tgt = db.get_target(target_id)
        if not tgt:
            raise HTTPException(status_code=404, detail="目标邮箱不存在")
        cu = str(tgt.get("code_url") or "")
        if cu.startswith("outlook://"):
            try:
                oc = json.loads(cu[len("outlook://"):])
                raw = f"{oc.get('email') or tgt['email']}----{oc.get('password') or ''}----{oc.get('client_id') or ''}----{oc.get('refresh_token') or ''}"
            except Exception:
                raw = f"{tgt['email']}----{cu}"
        else:
            raw = f"{tgt['email']}----{cu}"
        return {"ok": True, "id": target_id, "email": tgt["email"], "raw": raw}

    @router.get("/backup/db")
    def backup_db():
        db_path = Path(db.db_path)
        if not db_path.is_file():
            raise HTTPException(status_code=404, detail="数据库文件不存在")
        fd, tmp_name = tempfile.mkstemp(prefix="bindflow_bak_", suffix=".db")
        os.close(fd)
        try:
            src_conn = sqlite3.connect(str(db_path), timeout=15)
            dst_conn = sqlite3.connect(tmp_name)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            data = Path(tmp_name).read_bytes()
        finally:
            try:
                os.unlink(tmp_name)
            except Exception:
                pass
        ts = time.strftime("%Y%m%d_%H%M%S")
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="bindflow_workbench_{ts}.db"'},
        )

    @router.get("/link/status")
    def get_link_status():
        return {"ok": True, "links": engine.get_link_status()}

    @router.post("/link/sync-5015")
    def sync_5015():
        try:
            return engine.sync_5015_status()
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/link/test")
    def test_linked_service(payload: dict[str, Any] = Body(...)):
        from src.codex_linker import CodexReceiverHttpClient
        service = str(payload.get("service") or "5020").strip()
        if service not in {"5020", "5015"}:
            raise HTTPException(status_code=400, detail="service 必须是 5020 或 5015")
        base_url, pw = engine._resolve_link_creds(
            service,
            override_url=str(payload.get("url") or "").strip(),
            override_pw=str(payload.get("password") or "").strip(),
        )
        try:
            if service == "5020":
                s = engine._login_5020_session(base_url, pw)
                try:
                    hr = s.get(f"{base_url}/health", timeout=6)
                    if hr.status_code != 200:
                        return {"ok": False, "service": "5020", "url": base_url, "detail": f"/health 返回 HTTP {hr.status_code}"}
                    cdks = s.get(f"{base_url}/api/ph5/cdks", timeout=6).json()
                    cnt = cdks.get("counts") or {}
                    return {
                        "ok": True,
                        "service": "5020",
                        "url": base_url,
                        "cdk_available": int(cnt.get("available") or 0),
                        "cdk_total": int(cnt.get("total") or 0),
                        "detail": f"5020 连接与鉴权正常（半价 CDK 可用 {int(cnt.get('available') or 0)}/{int(cnt.get('total') or 0)}）",
                    }
                finally:
                    s.close()
            else:
                cli = CodexReceiverHttpClient(base_url, pw, timeout=8.0)
                cli.overview()
                return {"ok": True, "service": "5015", "url": base_url, "detail": "5015 接码机连接与 JSON 鉴权正常"}
        except Exception as e:
            return {"ok": False, "service": service, "url": base_url, "detail": str(e)}

    def _get_chain_mgr():
        nonlocal chain_mgr
        if chain_mgr is None:
            from src.proxy_chain import ProxyChainManager
            chain_mgr = ProxyChainManager(Path("/opt/gpt-bindflow/data/proxy-chain.json"))
        return chain_mgr

    @router.get("/proxy-chain")
    def get_proxy_chain():
        mgr = _get_chain_mgr()
        st = mgr.status()
        if not mgr.config_path.is_file():
            st["base_port"] = 31300
        return {"ok": True, "chain": st}

    @router.post("/proxy-chain")
    def configure_proxy_chain(payload: dict[str, Any] = Body(...)):
        mgr = _get_chain_mgr()
        enabled = bool(payload.get("enabled", False))
        first_hop = str(payload.get("first_hop") or "").strip()
        base_port = int(payload.get("base_port") or 31300)
        upstreams = payload.get("upstreams") or ""
        apply_to_pool = bool(payload.get("apply_to_pool", True))
        try:
            st = mgr.configure(
                enabled=enabled,
                first_hop=first_hop,
                base_port=base_port,
                upstreams=upstreams,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        applied_pool = False
        if enabled and apply_to_pool and st.get("local_proxies"):
            db.save_settings({"proxy_pool": list(st["local_proxies"])})
            applied_pool = True
        return {"ok": True, "chain": st, "applied_to_pool": applied_pool}

    @router.post("/accounts/probe-promos")
    def probe_promos(payload: dict[str, Any] = Body(default={})):
        ids = (payload or {}).get("account_ids")
        id_list = [str(x) for x in ids] if isinstance(ids, list) and ids else None
        return engine.probe_promos_batch(id_list)

    @router.get("/cdks")
    def list_cdks(status: str = "all", q: str = ""):
        return {"ok": True, "counts": db.cdk_counts(), "items": db.list_cdks(status=status, q=q)}

    @router.post("/cdks/import")
    def import_cdks(payload: dict[str, Any] = Body(...)):
        raw = str(payload.get("text") or "")
        codes = []
        for ln in raw.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            # Support bare CDK or "xxx----CDK" or space-separated tokens
            tok = s.split("----")[0].strip() if "----" in s else s.split()[0].strip()
            if len(tok) >= 6:
                codes.append(tok)
        if not codes:
            raise HTTPException(status_code=400, detail="未识别到有效 CDK 卡密")
        res = db.import_cdks(codes)
        return {"ok": True, **res, "counts": db.cdk_counts()}

    @router.post("/cdks/inspect")
    def inspect_cdks(payload: dict[str, Any] = Body(default={})):
        codes = (payload or {}).get("codes")
        code_list = [str(x) for x in codes] if isinstance(codes, list) and codes else None
        return engine.inspect_cdks(code_list)

    @router.post("/cdks/delete")
    def delete_cdks(payload: dict[str, Any] = Body(...)):
        codes = [str(x) for x in (payload.get("codes") or [])]
        cnt = db.delete_cdks(codes)
        return {"ok": True, "count": cnt, "counts": db.cdk_counts()}

    @router.post("/recharge/start")
    def start_recharge_plus(payload: dict[str, Any] = Body(default={})):
        ids = (payload or {}).get("account_ids")
        id_list = [str(x) for x in ids] if isinstance(ids, list) and ids else None
        try:
            lim = int((payload or {}).get("limit") or 0)
            conc_raw = (payload or {}).get("concurrency")
            conc = int(conc_raw) if conc_raw is not None and str(conc_raw).strip() != "" else None
            ap_raw = (payload or {}).get("auto_push_5015")
            ap = bool(ap_raw) if ap_raw is not None else None
            req_email_raw = (payload or {}).get("require_email_rebound")
            req_email = bool(req_email_raw) if req_email_raw is not None else None
            req_totp_raw = (payload or {}).get("require_totp_rebound")
            req_totp = bool(req_totp_raw) if req_totp_raw is not None else None
            fill_raw = (payload or {}).get("fill_to_success")
            fill_ok = bool(fill_raw) if fill_raw is not None else None
            st = engine.start_recharge_plus(
                id_list,
                limit=lim,
                concurrency=conc,
                auto_push_5015=ap,
                require_email_rebound=req_email,
                require_totp_rebound=req_totp,
                fill_to_success=fill_ok,
            )
            return {"ok": True, "recharge": st}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/recharge/stop")
    def stop_recharge_plus():
        return {"ok": True, "recharge": engine.stop_recharge_plus()}

    @router.post("/recharge/clear-queue")
    def clear_recharge_queue():
        return {"ok": True, "recharge": engine.clear_recharge_queue()}

    @router.get("/accounts/{account_id}/codex-download")
    def download_codex_cred(account_id: str):
        acc = db.get_account(account_id)
        if not acc or not acc.get("codex_json"):
            raise HTTPException(status_code=404, detail="该账号暂无 Codex 凭证，请先点「同步接码」")
        em = str(acc.get("current_email") or account_id).strip().lower()
        plan = str(acc.get("plan_type") or "plus").strip().lower() or "plus"
        fname = f"codex-{em}-{plan}.json"
        return Response(
            content=str(acc["codex_json"]).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @router.get("/accounts/export-csv")
    def export_accounts_csv(filter: str = "stage_plus"):
        accs = db.list_accounts(include_secrets=False)
        flt = str(filter or "stage_plus").strip().lower()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["current_email", "source_email", "plan_type", "plus_active_until", "recharge_cdk", "sms_status", "sms_cost_usd", "sms_cost_cny", "export_count", "exported_at", "note", "updated_at"])
        for a in accs:
            sk = _classify_stage(a)
            if flt in {"stage_plus", "plus_all"} and sk not in {"stage_plus_sms", "stage_ship_ready"}:
                continue
            w.writerow([
                a.get("current_email", ""),
                a.get("source_email", ""),
                a.get("plan_type", ""),
                a.get("plus_active_until", ""),
                a.get("recharge_cdk", ""),
                a.get("sms_status", ""),
                a.get("sms_cost_usd", 0),
                a.get("sms_cost_cny", 0),
                a.get("export_count", 0),
                a.get("exported_at", ""),
                a.get("note", ""),
                a.get("updated_at", ""),
            ])
        ts = time.strftime("%Y%m%d_%H%M%S")
        data = ("\ufeff" + buf.getvalue()).encode("utf-8")
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="bindflow_ledger_{ts}.csv"'},
        )

    return router


