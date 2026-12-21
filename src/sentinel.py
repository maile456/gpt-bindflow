"""Sentinel proof-of-work token generation (pure Python, no browser, no Node).

Flow:
1. Build the SDK-compatible fingerprint array `p` from a profile;
2. POST it to https://sentinel.openai.com/backend-api/sentinel/req;
3. Solve the returned proof-of-work (FNV-1a over `seed + base64(p)`);
4. Assemble the `openai-sentinel-token` (+ `openai-sentinel-so-token`) header values.

Everything here mirrors the shipped `sdk.js` logic; no JS runtime is involved.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import random
import time
from typing import Any, Callable

from .fingerprint import js_date_string

SENTINEL_REQ_URL = "https://sentinel.openai.com/backend-api/sentinel/req"
SENTINEL_REQUIREMENTS_PREFIX = "gAAAAAC"
SENTINEL_ENFORCEMENT_PREFIX = "gAAAAAB"
SENTINEL_POW_SUFFIX = "~S"

# `sv` = the sdk.js build the server expects; overridable through .env.
DEFAULT_SENTINEL_SV = "20260219f9f6"

# Flows the login protocol uses.
FLOW_AUTHORIZE_CONTINUE = "authorize_continue"
FLOW_PASSWORD_VERIFY = "password_verify"
FLOW_MFA_VERIFY = "mfa_verify"

_MAX_POW_ATTEMPTS = 500_000


class SentinelError(RuntimeError):
    """Raised when the challenge cannot be turned into a usable token."""


def _imul(a: int, b: int) -> int:
    return (int(a) * int(b)) & 0xFFFFFFFF


def fnv1a_hash(text: str) -> str:
    """32-bit FNV-1a + murmur finalizer, exactly as sdk.js computes it."""
    h = 2166136261
    for ch in text:
        h ^= ord(ch)
        h = _imul(h, 16777619)
    h ^= h >> 16
    h = _imul(h, 2246822507)
    h ^= h >> 13
    h = _imul(h, 3266489909)
    h ^= h >> 16
    return format(h & 0xFFFFFFFF, "08x")


def build_config(
    profile: dict[str, Any],
    *,
    device_id: str,
    attempt: int | float = 1,
    elapsed_ms: float = 0.0,
    sentinel_sid: str = "",
    search_params: str = "",
) -> list[Any]:
    """Build the `p` fingerprint array (25 slots) for one challenge."""
    flags = dict(profile.get("window_feature_flags") or {})
    script_samples = list(profile.get("script_src_samples") or [])
    document_keys = list(profile.get("document_key_samples") or [])
    window_keys = list(profile.get("window_key_samples") or [])
    navigator_samples = list(profile.get("navigator_proto_samples") or [])

    react_keys = [
        str(profile.get("react_listening_key") or ""),
        str(profile.get("react_container_key") or ""),
        str(profile.get("react_resources_key") or ""),
    ]
    react_keys = [k for k in react_keys if k]

    perf_now = random.uniform(1000, 8000)
    time_origin = time.time() * 1000 - perf_now

    return [
        int(profile.get("screen_width", 1680)) + int(profile.get("screen_height", 1050)),
        js_date_string(profile),
        int(profile.get("js_heap_size_limit", 4294967296)),
        attempt,
        str(profile.get("user_agent") or ""),
        random.choice(script_samples) if script_samples else "https://sentinel.openai.com/sentinel/sdk.js",
        str(profile.get("build_id") or ""),
        str(profile.get("navigator_language") or "en-US"),
        ",".join(profile.get("navigator_languages") or ["en-US"]),
        round(elapsed_ms) if elapsed_ms else random.randint(1, 100),
        random.choice(navigator_samples) if navigator_samples else "javaEnabled-function javaEnabled() { [native code] }",
        random.choice(document_keys + react_keys) if (document_keys or react_keys) else "cookie",
        random.choice(window_keys) if window_keys else "window",
        round(perf_now, 10),
        str(sentinel_sid or device_id),
        search_params,
        int(profile.get("hardware_concurrency", 8)),
        round(time_origin, 1),
        int(flags.get("ai", 0)),
        int(flags.get("InstallTrigger", 0)),
        int(flags.get("cache", 0)),
        int(flags.get("data", 0)),
        int(flags.get("solana", 0)),
        int(flags.get("dump", 0)),
        int(flags.get("requestIdleCallback", 1)),
    ]


def encode_config(config: list[Any]) -> str:
    """`JSON.stringify` -> UTF-8 bytes -> base64, same as TextEncoder + btoa."""
    raw = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def requirements_token(
    profile: dict[str, Any],
    *,
    device_id: str,
    sentinel_sid: str = "",
    search_params: str = "",
) -> str:
    """The `p` value sent with the very first sentinel/req (no PoW yet)."""
    config = build_config(
        profile,
        device_id=device_id,
        attempt=1,
        sentinel_sid=sentinel_sid,
        search_params=search_params,
    )
    return SENTINEL_REQUIREMENTS_PREFIX + encode_config(config) + SENTINEL_POW_SUFFIX


def solve_proof_of_work(
    seed: str,
    difficulty: str,
    profile: dict[str, Any],
    *,
    device_id: str,
    sentinel_sid: str = "",
    max_attempts: int = _MAX_POW_ATTEMPTS,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Brute-force the nonce so `fnv1a(seed + base64(p))[:len(difficulty)] <= difficulty`."""
    if not seed or not difficulty:
        raise SentinelError("PoW challenge 缺少 seed/difficulty")
    diff_len = len(str(difficulty))
    config = build_config(
        profile,
        device_id=device_id,
        attempt=0,
        sentinel_sid=sentinel_sid,
    )
    started = time.time() * 1000
    attempts = max(1, int(max_attempts))
    for i in range(attempts):
        if cancel_check is not None and (i & 0x3FF) == 0 and cancel_check():
            raise SentinelError("PoW 求解被取消")
        config[3] = i
        config[9] = round(time.time() * 1000 - started)
        encoded = encode_config(config)
        if fnv1a_hash(seed + encoded)[:diff_len] <= str(difficulty):
            return encoded + SENTINEL_POW_SUFFIX
    raise SentinelError(f"PoW 在 {attempts} 次尝试内未求解（difficulty={difficulty}）")


def build_requirements_body(*, p: str, device_id: str, flow: str) -> str:
    """Body of POST sentinel/req."""
    return json.dumps({"p": p, "id": device_id, "flow": flow}, separators=(",", ":"))


def challenge_requirements(challenge: dict[str, Any]) -> list[str]:
    """Which anti-automation checks the server currently demands."""
    out: list[str] = []
    for key in ("turnstile", "so", "proofofwork"):
        item = challenge.get(key)
        if isinstance(item, dict) and item.get("required"):
            out.append(key)
    return out


def build_sentinel_headers(
    challenge: dict[str, Any] | None,
    *,
    flow: str,
    device_id: str,
    profile: dict[str, Any],
    sentinel_sid: str = "",
    max_pow_attempts: int = _MAX_POW_ATTEMPTS,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, str]:
    """Return (openai-sentinel-token, openai-sentinel-so-token) header values."""
    challenge = challenge or {}
    token = str(challenge.get("token") or "")

    pow_data = challenge.get("proofofwork") if isinstance(challenge.get("proofofwork"), dict) else {}
    if pow_data.get("required"):
        answer = solve_proof_of_work(
            str(pow_data.get("seed") or ""),
            str(pow_data.get("difficulty") or ""),
            profile,
            device_id=device_id,
            sentinel_sid=sentinel_sid,
            max_attempts=max_pow_attempts,
            cancel_check=cancel_check,
        )
        proof = SENTINEL_ENFORCEMENT_PREFIX + answer
    else:
        proof = requirements_token(profile, device_id=device_id, sentinel_sid=sentinel_sid)

    turnstile = challenge.get("turnstile") if isinstance(challenge.get("turnstile"), dict) else {}
    turnstile_token = str(turnstile.get("dx") or turnstile.get("token") or "")

    payload: dict[str, Any] = {
        "p": proof,
        "t": turnstile_token,
        "c": token,
        "id": device_id,
        "flow": flow,
    }
    so_value = challenge.get("so") if isinstance(challenge.get("so"), dict) else None
    if so_value:
        payload["so"] = str(so_value.get("dx") or so_value.get("token") or "")

    header = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    so_header = ""
    if payload.get("so"):
        so_header = json.dumps(
            {"so": payload["so"], "c": token, "id": device_id, "flow": flow},
            separators=(",", ":"),
            ensure_ascii=False,
        )
    return header, so_header


def turnstile_wall(challenge: dict[str, Any] | None) -> bool:
    """True when the server insists on an interactive Turnstile pass."""
    item = (challenge or {}).get("turnstile")
    return bool(isinstance(item, dict) and item.get("required") and not (item.get("dx") or item.get("token")))


def digest(text: str) -> str:
    """Stable short digest used for log correlation (never leaks token contents)."""
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()[:12]
