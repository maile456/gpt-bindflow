#!/usr/bin/env python3
"""Standalone client for the local account login + email-change pipeline.

The client keeps the submitted credential lines in memory only, sends them to
the already-configured local WebUI API, and prints redacted progress.  The
server performs protocol login, automatic mailbox OTP retrieval, qualification,
begin, and verify.  The normal result file contains no password, TOTP seed,
OTP, cookie, or raw mailbox URL.  An explicit ``--credential-export-format``
request writes the separately named credential export after a terminal run.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


EMAIL_RE = re.compile(r"^[^<>:\"/\\|?*\s@]+@[^<>:\"/\\|?*\s@]+\.[^<>:\"/\\|?*\s@]+$")
BASE32_RE = re.compile(r"^[A-Z2-7]+=*$", re.IGNORECASE)
TERMINAL_STATES = {"done", "completed", "failed", "partial", "cancelled"}
STRUCTURAL_TEXT_KEYS = {"run_id", "id", "timestamp", "created_at", "started_at", "finished_at"}
SENSITIVE_KEY_RE = re.compile(
    r"(?:authorization|cookie|token|secret|password|passwd|otp|code|csrf|session|sid|api[-_]?key|device[-_]?id|account[-_]?id)",
    re.IGNORECASE,
)
EMAIL_TEXT_RE = re.compile(r"\b[^\s@<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
OTP_TEXT_RE = re.compile(r"(?<!\d)\d{6}(?!\d)")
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


class InputError(ValueError):
    """A local input or pairing error."""


class ApiError(RuntimeError):
    """A redacted API transport or response error."""


def mask_email(value: Any) -> str:
    text = str(value or "").strip()
    if "@" not in text:
        return "<EMAIL>"
    local, domain = text.split("@", 1)
    if len(local) <= 2:
        return f"{local[:1]}***@{domain}"
    return f"{local[:1]}***{local[-1]}@{domain}"


def redact_text(value: Any, limit: int = 320) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    text = re.sub(
        r"(?i)\b(?:password|passwd|pwd|secret|totp|access[_-]?token|refresh[_-]?token)\s*[:=]\s*[^\s,;}]+'?",
        "<CREDENTIAL>",
        text,
    )
    text = EMAIL_TEXT_RE.sub("<EMAIL>", text)
    text = URL_TEXT_RE.sub("<URL>", text)
    text = OTP_TEXT_RE.sub("<OTP>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <TOKEN>", text)
    text = re.sub(r"\b[A-Za-z0-9_-]{40,}\b", "<DYNAMIC>", text)
    return text[:limit]


def safe_value(value: Any, key: str = "", depth: int = 0) -> Any:
    """Keep output useful while removing credential-shaped fields."""
    if SENSITIVE_KEY_RE.search(str(key or "")):
        return "<REDACTED>"
    if depth > 8:
        return "<NESTED>"
    if isinstance(value, str) and str(key or "").casefold() in {
        "email", "source_email", "replacement_email", "target_email",
    }:
        return mask_email(value)
    if isinstance(value, dict):
        output: dict[str, Any] = {}
        for raw_key, item in value.items():
            key_text = str(raw_key)
            output_key = mask_email(key_text) if EMAIL_RE.fullmatch(key_text) else key_text
            output[output_key] = safe_value(item, key_text, depth + 1)
        return output
    if isinstance(value, (list, tuple)):
        return [safe_value(item, key, depth + 1) for item in list(value)[:1000]]
    if isinstance(value, str) and str(key or "").casefold() in STRUCTURAL_TEXT_KEYS:
        return value[:320]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return redact_text(value)


def _split_delimiter(line: str) -> str:
    if "----" in line:
        return "----"
    if "====" in line:
        return "===="
    return ""


def _read_lines(path: Path, label: str) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"读取{label}失败: {type(exc).__name__}") from exc
    lines = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    if not lines:
        raise InputError(f"{label}为空")
    return lines


def _parse_login(line: str, line_no: int) -> tuple[str, str, str]:
    delimiter = _split_delimiter(line)
    first = line.find(delimiter) if delimiter else -1
    last = line.rfind(delimiter) if delimiter else -1
    if not delimiter or first <= 0 or last <= first:
        raise InputError(f"登录文件第 {line_no} 行应为邮箱----密码----TOTP密钥")
    email = line[:first].strip().lower()
    password = line[first + len(delimiter):last].strip()
    secret = re.sub(r"[\s_-]", "", line[last + len(delimiter):]).strip().upper()
    if not EMAIL_RE.fullmatch(email):
        raise InputError(f"登录文件第 {line_no} 行邮箱格式无效")
    if not password:
        raise InputError(f"登录文件第 {line_no} 行密码为空")
    if len(secret) < 16 or not BASE32_RE.fullmatch(secret):
        raise InputError(f"登录文件第 {line_no} 行 TOTP 密钥格式无效")
    return email, password, secret


def _parse_target(line: str, line_no: int) -> tuple[str, str]:
    delimiter = _split_delimiter(line)
    if not delimiter:
        raise InputError(f"换绑文件第 {line_no} 行应为邮箱----HTTP(S)取码地址")
    email, url = (part.strip() for part in line.split(delimiter, 1))
    if not EMAIL_RE.fullmatch(email.lower()):
        raise InputError(f"换绑文件第 {line_no} 行邮箱格式无效")
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise InputError(f"换绑文件第 {line_no} 行取码地址无效") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise InputError(f"换绑文件第 {line_no} 行取码地址必须是 HTTP(S)")
    return email.lower(), url


def validate_files(source_file: Path, target_file: Path) -> tuple[list[str], list[str]]:
    source_lines = _read_lines(source_file, "登录文件")
    target_lines = _read_lines(target_file, "换绑文件")
    if len(source_lines) != len(target_lines):
        raise InputError(f"登录与换绑行数必须一致（{len(source_lines)} vs {len(target_lines)}）")
    source_emails: list[str] = []
    target_emails: list[str] = []
    for index, line in enumerate(source_lines, 1):
        source_emails.append(_parse_login(line, index)[0])
    for index, line in enumerate(target_lines, 1):
        target_emails.append(_parse_target(line, index)[0])
    if len(set(source_emails)) != len(source_emails):
        raise InputError("登录文件含重复邮箱")
    if len(set(target_emails)) != len(target_emails):
        raise InputError("换绑文件含重复邮箱")
    overlap = set(source_emails) & set(target_emails)
    if overlap:
        raise InputError("源邮箱与换绑邮箱不能相同")
    return source_lines, target_lines


def _local_opener(api_base: str) -> urllib.request.OpenerDirector:
    host = urllib.parse.urlparse(api_base).hostname or ""
    if host in {"127.0.0.1", "localhost", "::1"}:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


def request_json(api_base: str, path: str, *, method: str = "GET", body: dict[str, Any] | None = None,
                 timeout: float = 30.0) -> dict[str, Any]:
    base = api_base.rstrip("/")
    url = f"{base}{path}"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
    )
    opener = _local_opener(base)
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", "replace")
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError as exc:
                raise ApiError("接口返回不是 JSON") from exc
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                payload = {}
        except Exception:
            payload = {}
        detail = payload.get("detail") if isinstance(payload, dict) else ""
        raise ApiError(f"接口返回 HTTP {exc.code}: {redact_text(detail or '请求失败')}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ApiError(f"接口连接失败: {type(exc).__name__}") from exc
    if not isinstance(payload, dict):
        raise ApiError("接口返回格式无效")
    return payload


def _normalize_credential_mode(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        return "access_token"
    mode = _CREDENTIAL_MODE_ALIASES.get(raw, raw)
    if mode not in {"access_token", "new_account_credentials"}:
        raise InputError("凭证导出模式必须是 access_token 或 new_account_credentials")
    return mode


def _credential_rows(payload: dict[str, Any], mode: str) -> tuple[list[dict[str, str]], bool]:
    """Normalize either explicit export view; return rows and legacy marker."""
    raw_rows = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(raw_rows, list):
        raise ApiError("完整凭证导出格式无效")
    legacy = mode == "access_token" and all(
        isinstance(item, dict) and any(key in item for key in CREDENTIAL_EXPORT_COLUMNS[:3])
        for item in raw_rows
    )
    rows: list[dict[str, str]] = []
    for item in raw_rows:
        if not isinstance(item, dict):
            continue
        if mode == "access_token":
            token = str(item.get("access_token") or "").strip()
            if not token or len(token) > 20000:
                continue
            if legacy:
                rows.append({
                    "source_email": str(item.get("source_email") or "").strip()[:320],
                    "replacement_email": str(item.get("replacement_email") or "").strip()[:320],
                    "token_status": str(item.get("token_status") or "").strip()[:64],
                    "access_token": token,
                })
            else:
                rows.append({"access_token": token})
            continue
        credential = str(item.get("credential") or "").strip()
        if not credential:
            email = str(item.get("new_account_email") or item.get("replacement_email") or "").strip()
            password = str(item.get("password") or "").strip()
            secret = str(item.get("totp_secret") or "").strip()
            if email and password and secret:
                credential = f"{email}----{password}----{secret}"
        credential = credential.replace("\r", "").replace("\n", "")[:25000]
        if credential:
            rows.append({"credential": credential})
    return rows, legacy


def write_credential_export(
    payload: dict[str, Any],
    path: Path,
    file_format: str,
    mode: str = "access_token",
) -> int:
    """Write one explicit credential view without passing secrets to safe_value."""
    mode = _normalize_credential_mode(mode)
    rows, legacy = _credential_rows(payload, mode)
    if not rows:
        label = "access_token" if mode == "access_token" else "新账号凭证"
        raise ApiError(f"任务完成但没有可导出的 {label}")
    file_format = str(file_format or "json").strip().lower()
    if file_format not in {"json", "csv", "txt"}:
        raise InputError("凭证导出格式必须是 none、json、csv 或 txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode == "access_token":
        lines = [item["access_token"] for item in rows]
        fields = CREDENTIAL_EXPORT_COLUMNS if legacy else TOKEN_EXPORT_COLUMNS
    else:
        lines = [item["credential"] for item in rows]
        fields = NEW_ACCOUNT_EXPORT_COLUMNS
    if file_format == "txt":
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif file_format == "json":
        output = {
            "version": 1 if legacy else 2,
            "run_id": str(payload.get("run_id") or ""),
            "mode": mode,
            "results": rows,
        }
        path.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        with path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    return len(rows)


def _progress_signature(snapshot: dict[str, Any]) -> tuple[Any, ...]:
    results = snapshot.get("results") or []
    statuses: list[str] = []
    if isinstance(results, list):
        for row in results:
            if not isinstance(row, dict):
                continue
            stages = row.get("stages") or {}
            if isinstance(stages, dict):
                statuses.extend(f"{key}:{(value or {}).get('status', '')}" for key, value in stages.items() if isinstance(value, dict))
    logs = snapshot.get("logs") or []
    tail = logs[-1] if isinstance(logs, list) and logs else {}
    return (
        snapshot.get("state"), snapshot.get("completed"), snapshot.get("succeeded"),
        snapshot.get("failed"), tuple(statuses), redact_text((tail or {}).get("detail", "")),
    )


def print_progress(snapshot: dict[str, Any]) -> None:
    state = str(snapshot.get("state") or snapshot.get("status") or "unknown")
    counts = f"完成 {snapshot.get('completed', 0)}/{snapshot.get('total', 0)}，成功 {snapshot.get('succeeded', 0)}，失败 {snapshot.get('failed', 0)}"
    logs = snapshot.get("logs") or []
    tail = logs[-1] if isinstance(logs, list) and logs else {}
    detail = redact_text((tail or {}).get("detail", ""))
    print(f"[{time.strftime('%H:%M:%S')}] {state}；{counts}" + (f"；{detail}" if detail else ""), flush=True)


def _snapshot_succeeded(snapshot: dict[str, Any]) -> bool:
    """Require the server's explicit change/verify success marker."""
    results = snapshot.get("results")
    if not isinstance(results, list) or not results:
        return False
    try:
        expected = int(snapshot.get("total", len(results)) or 0)
        completed = int(snapshot.get("completed", expected) or 0)
    except (TypeError, ValueError):
        return False
    if expected != len(results) or completed != expected:
        return False
    if int(snapshot.get("failed", 0) or 0) != 0:
        return False
    for row in results:
        if not isinstance(row, dict) or str(row.get("status") or "").lower() != "success":
            return False
        change = (row.get("stages") or {}).get("change")
        if not isinstance(change, dict) or str(change.get("status") or "").lower() != "ok":
            return False
        result = change.get("result") or {}
        response = result.get("response") or {}
        if str(result.get("status") or "").lower() != "changed" or response.get("success") is not True:
            return False
    return True


def run(args: argparse.Namespace) -> tuple[int, dict[str, Any], Path | None]:
    source_lines, target_lines = validate_files(Path(args.source_file), Path(args.target_file))
    credential_format = str(getattr(args, "credential_export_format", "none") or "none").strip().lower()
    explicit_credential_mode = bool(
        getattr(args, "credential_export_mode", "") or getattr(args, "access_token_export", False)
    )
    credential_mode = _normalize_credential_mode(
        getattr(args, "credential_export_mode", "")
        or ("access_token" if getattr(args, "access_token_export", False) else "")
    ) if explicit_credential_mode else ""
    if getattr(args, "access_token_export", False) and credential_mode not in {"", "access_token"}:
        raise InputError("--access-token-export 只能与 access_token 模式一起使用")
    if credential_format != "none" and not credential_mode:
        credential_mode = "access_token"
    if credential_mode and credential_format == "none":
        credential_format = "json"
    payload: dict[str, Any] = {
        "mode": "execute",
        "stages": ["login", "change"],
        "login_mailboxes": "\n".join(source_lines),
        "change_mailboxes": "\n".join(target_lines),
        "concurrency": int(args.concurrency),
        "otp_timeout": int(args.otp_timeout),
        "poll_interval": float(args.poll_interval),
        "timeout": float(args.request_timeout),
        # The mailbox service can return a local timestamp that lags the
        # begin request.  The server's verify.success marker remains the
        # final success gate.
        "allow_untimestamped_otp": True,
        "access_token_export": bool(credential_mode),
        "credential_export_mode": credential_mode,
    }
    started = request_json(args.api_base, "/api/account-pipeline/run", method="POST", body=payload, timeout=30)
    run_id = str(started.get("run_id") or "").strip()
    if not run_id:
        raise ApiError("后端没有返回任务 ID")
    if not args.json:
        print(f"已提交任务 {run_id[:12]}", flush=True)
    deadline = time.time() + min(
        3600,
        max(300, (int(args.otp_timeout) + int(args.request_timeout) + 60) * 2),
    )
    last_signature: tuple[Any, ...] | None = None
    snapshot: dict[str, Any] = started
    while time.time() <= deadline:
        snapshot = request_json(args.api_base, f"/api/account-pipeline/runs/{urllib.parse.quote(run_id, safe='')}", timeout=30)
        signature = _progress_signature(snapshot)
        if signature != last_signature:
            last_signature = signature
            if not args.json:
                print_progress(snapshot)
        state = str(snapshot.get("state") or snapshot.get("status") or "").lower()
        if state in TERMINAL_STATES or snapshot.get("finished_at"):
            break
        time.sleep(max(0.5, float(args.poll_interval)))
    else:
        raise ApiError("后端任务轮询超时")

    result_path: Path | None = None
    result_dir = Path(args.result_dir)
    if not args.no_write_result or credential_format != "none":
        result_dir.mkdir(parents=True, exist_ok=True)
    if not args.no_write_result:
        result_path = result_dir / f"run-{run_id}.json"
        result_path.write_text(json.dumps(safe_value(snapshot), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    credential_path: Path | None = None
    if credential_format != "none":
        effective_credential_mode = credential_mode or "access_token"
        export_path = f"/api/account-pipeline/runs/{urllib.parse.quote(run_id, safe='')}/access-token-export?format=json"
        if explicit_credential_mode:
            export_path += f"&mode={urllib.parse.quote(effective_credential_mode, safe='')}"
        credential_payload = request_json(args.api_base, export_path, timeout=30)
        stem = (
            "email-change-credentials"
            if not explicit_credential_mode and effective_credential_mode == "access_token"
            else "email-change-access-tokens"
            if effective_credential_mode == "access_token"
            else "email-change-new-account-credentials"
        )
        credential_path = result_dir / f"{stem}-{run_id}.{credential_format}"
        count = write_credential_export(credential_payload, credential_path, credential_format, effective_credential_mode)
        if not args.json:
            print(f"完整凭证导出（{count} 条）：{credential_path}")
    if args.json:
        print(json.dumps(safe_value(snapshot), ensure_ascii=False, indent=2))
        if credential_path:
            print(f"完整凭证导出：{credential_path}", file=sys.stderr)
    elif result_path:
        print(f"脱敏结果：{result_path}")
    state = str(snapshot.get("state") or snapshot.get("status") or "").lower()
    return (0 if state in {"done", "completed"} and _snapshot_succeeded(snapshot) else 1), snapshot, result_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="独立邮箱换绑客户端：登录、自动取码、换绑验证")
    parser.add_argument("--source-file", required=True, help="登录凭据文件：邮箱----密码----BASE32_TOTP_SECRET")
    parser.add_argument("--target-file", required=True, help="换绑邮箱文件：邮箱----HTTP(S)取码地址")
    parser.add_argument("--api-base", default=os.getenv("ACCOUNT_PIPELINE_API", "http://127.0.0.1:9876"))
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--otp-timeout", type=int, default=180)
    parser.add_argument("--poll-interval", type=float, default=3.0)
    parser.add_argument("--request-timeout", type=float, default=45.0)
    parser.add_argument("--json", action="store_true", help="只输出最终脱敏 JSON")
    parser.add_argument("--access-token-export", action="store_true", help="换绑成功后刷新并导出 access_token（JSON）")
    parser.add_argument(
        "--credential-export-mode",
        choices=("access_token", "new_account_credentials"),
        default="",
        help="导出内容：access_token 或 new_account_credentials",
    )
    parser.add_argument(
        "--credential-export-format",
        choices=("none", "json", "csv", "txt"),
        default="none",
        help="凭证导出格式；txt 为一行一条，可直接下载或复制",
    )
    parser.add_argument("--no-write-result", action="store_true")
    parser.add_argument("--result-dir", default=str(Path(__file__).resolve().parent / "logs"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if not 1 <= int(args.concurrency) <= 32:
            raise InputError("并发数必须在 1-32 之间")
        if not 10 <= int(args.otp_timeout) <= 600:
            raise InputError("OTP 等待时间必须在 10-600 秒之间")
        if not 0.5 <= float(args.poll_interval) <= 60:
            raise InputError("轮询间隔必须在 0.5-60 秒之间")
        if not 5 <= float(args.request_timeout) <= 180:
            raise InputError("请求超时必须在 5-180 秒之间")
        code, _, _ = run(args)
        return code
    except (InputError, ApiError) as exc:
        print(f"错误：{redact_text(exc)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已停止本地轮询；服务端任务状态以最终快照为准", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
