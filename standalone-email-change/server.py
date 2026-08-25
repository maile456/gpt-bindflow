#!/usr/bin/env python3
"""Self-contained web/API surface for the email-change application."""
from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import re
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from change_email_cli import safe_value


ROOT = Path(__file__).resolve().parent
STATIC_INDEX = ROOT / "static" / "index.html"

from backend_runtime.log_safety import setup_app_logging  # noqa: E402
from backend_runtime import pipeline_ops  # noqa: E402

setup_app_logging(level=logging.INFO)

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,100}$")
ALLOWED_STAGE_KEYS = ("login", "change")
EXPORT_COLUMNS = (
    "source_email", "replacement_email", "overall_status", "login_status",
    "change_status", "change_result", "verify_success", "login_elapsed_ms",
    "change_elapsed_ms", "message",
)
CREDENTIAL_EXPORT_COLUMNS = ("source_email", "replacement_email", "token_status", "access_token")
TOKEN_EXPORT_COLUMNS = ("access_token",)
NEW_ACCOUNT_EXPORT_COLUMNS = ("credential",)
_CREDENTIAL_MODE_ALIASES = {
    "token": "access_token",
    "access-token": "access_token",
    "credential": "new_account_credentials",
    "credentials": "new_account_credentials",
    "new-account": "new_account_credentials",
    "new_account": "new_account_credentials",
    "new-credentials": "new_account_credentials",
    "new_credentials": "new_account_credentials",
    "new-account-credentials": "new_account_credentials",
}

app = FastAPI(title="Standalone Email Change", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store_api_responses(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, private"
    return response


def _public_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Expose only login/change state and redacted progress information."""
    credential_export = snapshot.get("credential_export")
    output: dict[str, Any] = {
        key: snapshot.get(key)
        for key in (
            "ok", "run_id", "state", "status", "mode", "concurrency", "total",
            "completed", "succeeded", "failed", "message", "created_at",
            "started_at", "finished_at", "error",
        )
        if key in snapshot
    }
    if isinstance(credential_export, dict):
        output["credential_export"] = credential_export
    rows = []
    for row in snapshot.get("results") or []:
        if not isinstance(row, dict):
            continue
        public_row = {
            key: row.get(key)
            for key in ("source_email", "replacement_email", "status", "message", "started_at", "finished_at")
            if key in row
        }
        stages = row.get("stages") or {}
        public_row["stages"] = {
            key: stages[key] for key in ALLOWED_STAGE_KEYS if isinstance(stages, dict) and key in stages
        }
        rows.append(public_row)
    output["results"] = rows
    output["logs"] = [
        item for item in (snapshot.get("logs") or [])
        if isinstance(item, dict) and item.get("stage") != "promotions"
    ]
    public = safe_value(output)
    # ``safe_value`` intentionally redacts keys containing ``token``.  Counts
    # are non-secret progress metadata, so restore only validated scalar
    # counters after the general sanitizer has processed the snapshot.
    if isinstance(credential_export, dict) and isinstance(public.get("credential_export"), dict):
        public_meta = public["credential_export"]
        for key in ("count", "access_token_count", "new_account_count"):
            value = credential_export.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                public_meta[key] = value
        for key in ("requested", "ready"):
            value = credential_export.get(key)
            if isinstance(value, bool):
                public_meta[key] = value
    return public


def _public_start(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Keep the submit response limited to fields needed for polling."""
    output = {
        key: snapshot.get(key)
        for key in ("ok", "run_id", "state", "status", "total", "message")
        if key in snapshot
    }
    return safe_value(output)


def _export_rows(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten only redacted login/change fields for batch downloads."""
    rows: list[dict[str, Any]] = []
    for row in snapshot.get("results") or []:
        if not isinstance(row, dict):
            continue
        stages = row.get("stages") or {}
        login = stages.get("login") if isinstance(stages, dict) else {}
        change = stages.get("change") if isinstance(stages, dict) else {}
        login = login if isinstance(login, dict) else {}
        change = change if isinstance(change, dict) else {}
        result = change.get("result") if isinstance(change.get("result"), dict) else {}
        response = result.get("response") if isinstance(result.get("response"), dict) else {}
        rows.append({
            "source_email": row.get("source_email"),
            "replacement_email": row.get("replacement_email"),
            "overall_status": row.get("status"),
            "login_status": login.get("status"),
            "change_status": change.get("status"),
            "change_result": result.get("status"),
            "verify_success": response.get("success"),
            "login_elapsed_ms": login.get("elapsed_ms"),
            "change_elapsed_ms": change.get("elapsed_ms"),
            "message": row.get("message"),
        })
    return safe_value(rows)


def _error_or_json(payload: dict[str, Any]) -> JSONResponse | dict[str, Any]:
    if payload.get("ok") is False and payload.get("status_code"):
        status = int(payload.get("status_code") or 502)
        body = safe_value({"ok": False, "detail": str(payload.get("detail") or "后端请求失败")[:200]})
        return JSONResponse(body, status_code=status)
    return payload


def _normalize_credential_mode(value: str | None) -> tuple[str, bool]:
    raw = str(value or "").strip().lower()
    if not raw:
        return "access_token", True
    mode = _CREDENTIAL_MODE_ALIASES.get(raw, raw)
    if mode not in {"access_token", "new_account_credentials"}:
        raise HTTPException(400, "凭证导出模式仅支持 access_token 或 new_account_credentials")
    return mode, False


def _credential_export_rows(raw_rows: Any, mode: str, *, legacy: bool) -> list[dict[str, str]]:
    """Filter upstream credential rows and select one explicit export view."""
    if not isinstance(raw_rows, list):
        return []
    output: list[dict[str, str]] = []
    for item in raw_rows:
        if not isinstance(item, dict):
            continue
        if mode == "access_token":
            token = str(item.get("access_token") or "").strip()
            if not token or len(token) > 20000:
                continue
            if legacy:
                output.append({
                    "source_email": str(item.get("source_email") or "").strip()[:320],
                    "replacement_email": str(item.get("replacement_email") or "").strip()[:320],
                    "token_status": str(item.get("token_status") or "").strip()[:64],
                    "access_token": token,
                })
            else:
                output.append({"access_token": token})
            continue
        credential = str(item.get("credential") or "").strip()
        if not credential:
            email = str(item.get("new_account_email") or item.get("replacement_email") or "").strip()
            password = str(item.get("password") or "").strip()
            secret = str(item.get("totp_secret") or "").strip()
            if email and password and secret:
                credential = f"{email}----{password}----{secret}"
        # A TXT line is deliberately single-line; reject control characters
        # rather than allowing a credential to inject extra output records.
        credential = credential.replace("\r", "").replace("\n", "")[:25000]
        if credential:
            output.append({"credential": credential})
    return output


@app.get("/api/standalone-health")
def standalone_health() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "standalone-email-change",
        "backend_ok": True,
        "runtime": "embedded",
    }


@app.get("/api/health")
def health() -> dict[str, Any]:
    return standalone_health()


@app.get("/api/stats")
def stats() -> dict[str, Any]:
    return standalone_health()


@app.post("/api/account-pipeline/run", response_model=None)
def start_pipeline(payload: dict[str, Any] = Body(...)) -> JSONResponse | dict[str, Any]:
    if not isinstance(payload, dict):
        raise HTTPException(422, "请求体必须是 JSON 对象")
    login = str(payload.get("login_mailboxes") or "")
    change = str(payload.get("change_mailboxes") or "")
    if not login or not change or len(login) > 1_000_000 or len(change) > 1_000_000:
        raise HTTPException(422, "登录和换绑内容不能为空且长度需小于 1MB")
    try:
        concurrency = max(1, min(32, int(payload.get("concurrency", 1))))
        otp_timeout = max(10, min(600, int(payload.get("otp_timeout", 180))))
        poll_interval = max(0.5, min(60.0, float(payload.get("poll_interval", 3))))
        request_timeout = max(5.0, min(180.0, float(payload.get("timeout", 45))))
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, "运行参数格式无效") from exc
    try:
        forwarded = pipeline_ops.start_run({
            "mode": "execute",
            "stages": ["login", "change"],
            "login_mailboxes": login,
            "change_mailboxes": change,
            "concurrency": concurrency,
            "otp_timeout": otp_timeout,
            "poll_interval": poll_interval,
            "timeout": request_timeout,
            "allow_untimestamped_otp": True,
            "access_token_export": str(payload.get("access_token_export") or "").strip().lower()
            in {"1", "true", "yes", "on"},
            "credential_export_mode": str(
                payload.get("credential_export_mode")
                or payload.get("credential_export_type")
                or ""
            ).strip().lower(),
        })
    except pipeline_ops.PipelineValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(500, f"流水线启动失败: {type(exc).__name__}") from exc
    return _public_start(forwarded)


@app.get("/api/account-pipeline/runs/{run_id}", response_model=None)
def pipeline_status(run_id: str) -> JSONResponse | dict[str, Any]:
    if not RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(400, "任务 ID 格式无效")
    forwarded = pipeline_ops.get_run(run_id)
    if forwarded is None:
        raise HTTPException(404, "流水线任务不存在或已过期")
    return _public_snapshot(forwarded)


@app.get("/api/account-pipeline/runs/{run_id}/export", response_model=None)
def export_pipeline(run_id: str, format: str = "csv") -> Response | JSONResponse:
    if not RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(400, "任务 ID 格式无效")
    file_format = str(format or "csv").strip().lower()
    if file_format not in {"csv", "json"}:
        raise HTTPException(400, "导出格式仅支持 csv 或 json")
    forwarded = pipeline_ops.get_run(run_id)
    if forwarded is None:
        raise HTTPException(404, "流水线任务不存在或已过期")
    snapshot = _public_snapshot(forwarded)
    rows = _export_rows(snapshot)
    filename = f"email-change-results-{run_id}.{file_format}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
    }
    if file_format == "json":
        payload = {
            "run_id": snapshot.get("run_id"),
            "state": snapshot.get("state"),
            "total": snapshot.get("total"),
            "completed": snapshot.get("completed"),
            "succeeded": snapshot.get("succeeded"),
            "failed": snapshot.get("failed"),
            "results": rows,
        }
        body = json.dumps(safe_value(payload), ensure_ascii=False, indent=2) + "\n"
        return Response(content=body.encode("utf-8"), media_type="application/json", headers=headers)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=EXPORT_COLUMNS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    body = "\ufeff" + stream.getvalue()
    return Response(content=body.encode("utf-8"), media_type="text/csv", headers=headers)


@app.get("/api/account-pipeline/runs/{run_id}/access-token-export", response_model=None)
def access_token_export(
    run_id: str,
    format: str = "json",
    mode: str | None = None,
) -> Response | JSONResponse:
    """Return a token-only or new-account-credential-only export.

    The facade always asks the upstream for JSON and renders the requested
    representation locally.  This keeps ``format=txt`` usable for both a
    browser copy action and a normal download while preserving the old JSON /
    CSV response when ``mode`` is omitted.
    """
    if not RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(400, "任务 ID 格式无效")
    file_format = str(format or "json").strip().lower()
    if file_format not in {"csv", "json", "txt"}:
        raise HTTPException(400, "凭证导出格式仅支持 csv、json 或 txt")
    export_mode, legacy = _normalize_credential_mode(mode)
    raw_rows = pipeline_ops.get_access_token_export(run_id, mode=export_mode)
    if raw_rows is None:
        raise HTTPException(404, "凭证导出未请求、任务仍在运行或任务不存在")
    rows = _credential_export_rows(raw_rows, export_mode, legacy=legacy)
    if not rows:
        label = "access_token" if export_mode == "access_token" else "新账号凭证"
        raise HTTPException(404, f"任务完成但没有可导出的 {label}")
    if export_mode == "access_token":
        lines = [item["access_token"] for item in rows]
        fields = CREDENTIAL_EXPORT_COLUMNS if legacy else TOKEN_EXPORT_COLUMNS
        stem = "email-change-credentials" if legacy else "email-change-access-tokens"
    else:
        lines = [item["credential"] for item in rows]
        fields = NEW_ACCOUNT_EXPORT_COLUMNS
        stem = "email-change-new-account-credentials"
    filename = f"{stem}-{run_id}.{file_format}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    if file_format == "txt":
        body = "\n".join(lines) + "\n"
        return Response(content=body.encode("utf-8"), media_type="text/plain", headers=headers)
    if file_format == "json":
        body = json.dumps(
            {
                "version": 1 if legacy else 2,
                "run_id": run_id,
                "mode": export_mode,
                "results": rows,
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
        return Response(content=body.encode("utf-8"), media_type="application/json", headers=headers)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return Response(content=("\ufeff" + stream.getvalue()).encode("utf-8"), media_type="text/csv", headers=headers)


@app.get("/api/account-pipeline/runs/{run_id}/credential-export", response_model=None)
def credential_export(
    run_id: str,
    format: str = "txt",
    mode: str = "access_token",
) -> Response | JSONResponse:
    """Short alias for clients that expose both credential export modes."""
    return access_token_export(run_id, format=format, mode=mode)


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_INDEX, media_type="text/html; charset=utf-8")


@app.get("/{path:path}")
def static_fallback(path: str) -> FileResponse:
    if path in {"", "index.html"}:
        return FileResponse(STATIC_INDEX, media_type="text/html; charset=utf-8")
    raise HTTPException(404, "资源不存在")


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="Standalone email-change server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9876)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("仅支持本机监听")
    uvicorn.run("server:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
