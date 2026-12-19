#!/usr/bin/env python3
"""Admin-password-protected wrapper around gpt-bindflow's FastAPI app."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs

import uvicorn
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

ROOT = Path(__file__).resolve().parent
env_file = ROOT / ".env"
if env_file.is_file():
    for raw_line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

import server as upstream_server  # noqa: E402

app = upstream_server.app
from workbench_db import WorkbenchDB
from workbench_engine import PipelineWorkbenchEngine
from workbench_api import create_workbench_router
_wb_db = WorkbenchDB(ROOT / 'data' / 'workbench.db')
_wb_engine = PipelineWorkbenchEngine(_wb_db)
_proxy_chain = None
try:
    import sys as _sys
    if "/opt/chatgpt-session-fetcher" not in _sys.path:
        _sys.path.append("/opt/chatgpt-session-fetcher")
    from src.proxy_chain import ProxyChainManager
    _proxy_chain = ProxyChainManager(ROOT / "data" / "proxy-chain.json")
    _proxy_chain.start_from_config()
except Exception:
    pass
app.router.routes[0:0] = create_workbench_router(_wb_db, _wb_engine, _proxy_chain).routes

_WEBUI_PASSWORD = os.getenv("WEBUI_PASSWORD", "").strip()
_COOKIE_NAME = "bindflow_admin_session"
_SECRET_KEY = os.getenv("WEBUI_SECRET_KEY", "").strip() or secrets.token_hex(32)


def _session_token() -> str:
    return hmac.new(
        _SECRET_KEY.encode("utf-8"),
        f"bindflow:{_WEBUI_PASSWORD}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _is_authenticated(request: Request) -> bool:
    if not _WEBUI_PASSWORD:
        return True
    cookie_val = request.cookies.get(_COOKIE_NAME, "")
    return bool(cookie_val) and hmac.compare_digest(cookie_val, _session_token())


_LOGIN_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GPT BindFlow · 管理员登录</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(145deg,#07111f,#0b1b2e);color:#e8f0fb;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
  .box{width:min(360px,calc(100vw - 32px));padding:28px 24px;border:1px solid #21344d;border-radius:16px;background:#0d1b2d;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h1{margin:0 0 6px;font-size:19px}
  p{margin:0 0 18px;color:#8fa6c2;font-size:12px}
  input{width:100%;box-sizing:border-box;padding:11px 12px;border:1px solid #29425f;border-radius:10px;background:#071321;color:#e8f0fb;font-size:15px;outline:none}
  input:focus{border-color:#46d5a7}
  button{width:100%;margin-top:12px;padding:11px;border:0;border-radius:10px;background:#46d5a7;color:#042218;font-weight:750;font-size:14px;cursor:pointer}
  button:hover{background:#5be0b5}
  .err{margin:10px 0 0;color:#ff8f9b;font-size:12px}
</style>
</head>
<body>
  <form class="box" method="post" action="/login">
    <h1>GPT BindFlow</h1>
    <p>邮箱协议换绑工作台 · 请输入管理员密码</p>
    <input type="password" name="password" placeholder="管理员密码" autocomplete="current-password" autofocus required>
    <button type="submit">登录控制台</button>
    __ERR__
  </form>
</body>
</html>"""


@app.middleware("http")
async def _admin_auth_gate(request: Request, call_next):
    path = request.url.path
    if path == "/health":
        return JSONResponse({"ok": True, "service": "gpt-bindflow"})
    if path == "/logout" and request.method == "POST":
        resp = RedirectResponse("/login", status_code=302)
        resp.delete_cookie(_COOKIE_NAME)
        return resp
    if path == "/login":
        if request.method in {"GET", "HEAD"}:
            if _is_authenticated(request):
                return RedirectResponse("/", status_code=302)
            return HTMLResponse(_LOGIN_HTML.replace("__ERR__", ""))
        if request.method == "POST":
            body_bytes = await request.body()
            ctype = (request.headers.get("content-type") or "").lower()
            password = ""
            if "application/json" in ctype:
                try:
                    data = json.loads(body_bytes.decode("utf-8", "replace"))
                    password = str((data or {}).get("password") or "")
                except Exception:
                    password = ""
            else:
                parsed = parse_qs(body_bytes.decode("utf-8", "replace"))
                password = str((parsed.get("password") or [""])[0])
            if not _WEBUI_PASSWORD or hmac.compare_digest(password.strip(), _WEBUI_PASSWORD):
                resp = RedirectResponse("/", status_code=302)
                resp.set_cookie(
                    key=_COOKIE_NAME,
                    value=_session_token(),
                    httponly=True,
                    samesite="lax",
                    max_age=86400 * 7,
                )
                return resp
            return HTMLResponse(
                _LOGIN_HTML.replace("__ERR__", '<div class="err">密码错误，请重试</div>'),
                status_code=401,
            )
    if _is_authenticated(request):
        return await call_next(request)
    if path.startswith("/api/"):
        return JSONResponse({"ok": False, "error": "请先登录管理员控制台"}, status_code=401)
    return RedirectResponse("/login", status_code=302)


if __name__ == "__main__":
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5060"))
    uvicorn.run(app, host=host, port=port, log_level="info")
