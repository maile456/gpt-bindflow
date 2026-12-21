"""Base32 TOTP normalization and 6-digit code generation."""
from __future__ import annotations

import base64
import re
from urllib.parse import parse_qs, urlparse

import pyotp


def normalize_totp_secret(raw: str) -> str:
    """Normalize a Base32 TOTP secret or otpauth:// URI into uppercase Base32."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("TOTP 密钥为空")
    if text.lower().startswith("otpauth://"):
        parsed = urlparse(text)
        secret_vals = parse_qs(parsed.query).get("secret") or []
        if not secret_vals or not secret_vals[0].strip():
            raise ValueError("otpauth URI 缺少 secret 参数")
        text = secret_vals[0].strip()
    cleaned = re.sub(r"[\s\-]+", "", text).upper()
    if len(cleaned) < 8:
        raise ValueError("TOTP 密钥长度过短")
    padded = cleaned + "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError("TOTP 密钥不是有效的 Base32 格式") from exc
    return cleaned


def current_totp(secret: str) -> str:
    """Return the current 6-digit TOTP code for the given Base32 secret."""
    normalized = normalize_totp_secret(secret)
    return str(pyotp.TOTP(normalized).now())
