"""Minimal JWT helpers used by the standalone account pipeline.

Only local token decoding is kept here.  Upload/export integrations from the
parent WebUI are intentionally not part of the standalone runtime.
"""
from __future__ import annotations

import base64
import json


def _decode_jwt_payload(token: str) -> dict:
    """Decode a JWT payload without validating its signature.

    The access token has already been obtained from the authenticated protocol
    flow; this helper is only used to read account/session metadata for request
    headers.  Malformed input is represented as an empty mapping.
    """
    try:
        parts = str(token or "").split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1]
        padding = "=" * ((4 - len(payload) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload + padding))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


def _get_auth(payload: dict) -> dict:
    """Return the namespaced authentication claims from a JWT payload."""
    if not isinstance(payload, dict):
        return {}
    auth = payload.get("https://api.openai.com/auth")
    return auth if isinstance(auth, dict) else {}


def _get_profile(payload: dict) -> dict:
    """Return the namespaced profile claims from a JWT payload."""
    if not isinstance(payload, dict):
        return {}
    profile = payload.get("https://api.openai.com/profile")
    return profile if isinstance(profile, dict) else {}


__all__ = ["_decode_jwt_payload", "_get_auth", "_get_profile"]
