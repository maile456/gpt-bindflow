"""Thread-safe configuration loader and atomic .env writer."""
from __future__ import annotations

import json
import os
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

_ENV_LOCK = threading.RLock()


def parse_proxy_pool(raw: Any) -> list[str]:
    """Parse PROXY_POOL from JSON array, dotenv-escaped JSON, or delimited lines."""
    if isinstance(raw, list):
        candidates = [str(v).strip() for v in raw if str(v).strip()]
    else:
        text = str(raw or "").strip()
        if not text:
            return []
        if text.startswith('"') and text.endswith('"'):
            try:
                decoded = json.loads(text)
                if isinstance(decoded, str):
                    text = decoded.strip()
            except Exception:
                text = text[1:-1].replace('\\"', '"').strip()
        elif text.startswith("'") and text.endswith("'"):
            text = text[1:-1].strip()
        candidates = []
        if text.startswith("["):
            try:
                loaded = json.loads(text)
                if isinstance(loaded, list):
                    candidates = [str(v).strip() for v in loaded if str(v).strip()]
            except Exception:
                candidates = []
        if not candidates:
            for line in text.splitlines():
                for part in line.split(","):
                    cleaned = part.strip().strip("[]").strip('"').strip("'")
                    if cleaned:
                        candidates.append(cleaned)
    deduped: list[str] = []
    for item in candidates:
        if item.startswith(("http://", "https://", "socks5://", "socks5h://")) and item not in deduped:
            deduped.append(item)
    return deduped


@dataclass
class Settings:
    project_root: Path
    data_dir: Path
    log_dir: Path
    host: str = "127.0.0.1"
    port: int = 5020

    def __post_init__(self) -> None:
        self._env_cache_sig: tuple[int, int] | None = None
        self._env_cache_data: dict[str, str] = {}

    @property
    def env_path(self) -> Path:
        return self.project_root / ".env"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "state.db"

    @property
    def proxy_chain_path(self) -> Path:
        return self.data_dir / "proxy-chain.json"

    def read_env(self) -> dict[str, str]:
        with _ENV_LOCK:
            try:
                st = self.env_path.stat()
                sig: tuple[int, int] | None = (int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                self._env_cache_sig = None
                self._env_cache_data = {}
                return {}
            if self._env_cache_sig == sig:
                return dict(self._env_cache_data)
            merged: dict[str, str] = {}
            try:
                raw = dotenv_values(self.env_path)
                for k, v in raw.items():
                    if k and v is not None:
                        merged[str(k)] = str(v)
            except Exception:
                pass
            self._env_cache_sig = sig
            self._env_cache_data = merged
            return dict(merged)

    def get(self, key: str, default: str = "") -> str:
        vals = self.read_env()
        if key in vals and vals[key] != "":
            return vals[key]
        return str(os.getenv(key, default) or default)

    def get_bool(self, key: str, default: bool = False) -> bool:
        val = self.get(key, "").strip().lower()
        if val in {"1", "true", "yes", "on"}:
            return True
        if val in {"0", "false", "no", "off"}:
            return False
        return default

    def get_int(self, key: str, default: int, *, minimum: int = 1, maximum: int = 1000) -> int:
        try:
            n = int(self.get(key, str(default)))
        except (TypeError, ValueError):
            n = default
        return max(minimum, min(maximum, n))

    def proxy_pool(self) -> list[str]:
        return parse_proxy_pool(self.get("PROXY_POOL", ""))

    def update_env(self, updates: dict[str, str]) -> dict[str, str]:
        """Atomically update keys in .env and mirror into os.environ."""
        with _ENV_LOCK:
            self.env_path.parent.mkdir(parents=True, exist_ok=True)
            lines = (
                self.env_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if self.env_path.is_file()
                else []
            )
            remaining = {str(k): str(v) for k, v in updates.items()}
            out: list[str] = []
            for line in lines:
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and "=" in stripped:
                    k = stripped.split("=", 1)[0].strip()
                    if k in remaining:
                        val = remaining.pop(k)
                        out.append(f"{k}={val}")
                        continue
                out.append(line)
            for k, val in remaining.items():
                out.append(f"{k}={val}")
            tmp = self.env_path.parent / f".env.{secrets.token_hex(6)}.tmp"
            tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
            os.replace(tmp, self.env_path)
            for k, val in updates.items():
                os.environ[str(k)] = str(val)
            return self.read_env()


def load_settings(
    project_root: Path | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
) -> Settings:
    root = Path(project_root or Path(__file__).resolve().parents[1]).resolve()
    data_dir = root / "data"
    log_dir = root / "logs"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    tmp = Settings(project_root=root, data_dir=data_dir, log_dir=log_dir)
    resolved_host = host or tmp.get("HOST", "127.0.0.1")
    resolved_port = port if port is not None else tmp.get_int("PORT", 5020, minimum=1, maximum=65535)
    return Settings(
        project_root=root,
        data_dir=data_dir,
        log_dir=log_dir,
        host=resolved_host,
        port=resolved_port,
    )
