"""Cross-platform path resolution for GPT BindFlow optional companion modules."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def resolve_fetcher_root() -> Path | None:
    """Resolve the directory containing the optional `src` package.

    Search order:
    1. `BINDFLOW_FETCHER_ROOT` environment variable
    2. Local repository root (`./src`)
    3. Sibling directory (`../chatgpt-session-fetcher`)
    4. Legacy Linux deployment path (`/opt/chatgpt-session-fetcher`)
    """
    candidates: list[Path] = []
    env_root = os.getenv("BINDFLOW_FETCHER_ROOT", "").strip()
    if env_root:
        candidates.append(Path(env_root).expanduser())
    if (ROOT / "src").is_dir():
        candidates.append(ROOT)
    candidates.append(ROOT.parent / "chatgpt-session-fetcher")
    candidates.append(Path("/opt/chatgpt-session-fetcher"))

    for cand in candidates:
        try:
            if cand.is_dir() and (cand / "src").is_dir():
                return cand
        except OSError:
            continue
    return None


def ensure_fetcher_in_path() -> Path | None:
    """Add resolved fetcher root (and repo root) to `sys.path` if available."""
    root_str = str(ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    resolved = resolve_fetcher_root()
    if resolved is not None:
        res_str = str(resolved)
        if res_str not in sys.path:
            sys.path.append(res_str)
    return resolved


def resolve_service_env_path(service: str) -> Path | None:
    """Resolve optional companion service `.env` file path without hardcoding."""
    if service == "5020":
        fetcher = resolve_fetcher_root()
        if fetcher is not None and (fetcher / ".env").is_file():
            return fetcher / ".env"
        return None
    if service == "5015":
        env_sms = os.getenv("BINDFLOW_SMS_RECEIVER_ROOT", "").strip()
        candidates: list[Path] = []
        if env_sms:
            candidates.append(Path(env_sms).expanduser() / ".env")
        candidates.append(ROOT.parent / "codex-auto-sms-receiver" / ".env")
        candidates.append(Path("/opt/codex-auto-sms-receiver/.env"))
        for cand in candidates:
            try:
                if cand.is_file():
                    return cand
            except OSError:
                continue
    return None
