"""Minimal in-memory compatibility surface for the migrated pipeline.

The email-change application deliberately does not persist submitted passwords,
TOTP seeds, cookies, or tokens.  Only the two helpers used by ``pipeline_ops``
are retained from the original WebUI database module.
"""
from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlparse


def normalize_totp_secret(raw: str) -> str:
    """Normalize and validate a Base32 secret or an ``otpauth://`` URI."""
    value = str(raw or "").strip()
    if not value:
        return ""
    if value.lower().startswith("otpauth://"):
        try:
            value = (parse_qs(urlparse(value).query).get("secret") or [""])[0]
        except Exception as exc:
            raise ValueError("otpauth URI is invalid") from exc
        if not value:
            raise ValueError("otpauth URI has no secret")
    value = value.replace(" ", "").replace("-", "").replace("_", "").upper()
    if not value or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=" for char in value):
        raise ValueError("TOTP secret contains non-Base32 characters")
    try:
        decoded = base64.b32decode(value + "=" * (-len(value) % 8))
    except Exception as exc:
        raise ValueError("TOTP secret is not valid Base32") from exc
    if len(decoded) < 10:
        raise ValueError("TOTP secret is too short")
    return value


def get_registered(_email: str) -> None:
    """Return no persisted credential: standalone runs are memory-only."""
    return None
