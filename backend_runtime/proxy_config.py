"""Minimal proxy URL normalization for the standalone protocol runtime."""
from __future__ import annotations

import urllib.parse


_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4"})
_HOST_SUFFIXES = (
    "ipipbright.net",
    "iprocket.io",
    "iprocket.pro",
    "1024proxy.io",
    "711proxy.com",
    "711proxy.net",
    "iproyal.net",
    "iproyal.com",
    "ipweb.cc",
)


def _looks_like_host(value: str) -> bool:
    host = str(value or "").strip().strip("[]").lower()
    return (
        "." in host
        or host in {"localhost", "::1"}
        or host.startswith(("127.", "10.", "192.168."))
        or any(host == suffix or host.endswith("." + suffix) for suffix in _HOST_SUFFIXES)
    )


def _four_field_proxy_url(value: str) -> str | None:
    """Normalize provider exports in either common four-field order."""
    text = str(value or "").strip()
    authority = text
    if "://" in text:
        scheme, authority = text.split("://", 1)
        if scheme.lower() not in _PROXY_SCHEMES:
            return None
    fields = authority.rsplit(":", 3)
    if len(fields) != 4 or not all(fields):
        return None

    candidates: list[tuple[str, str, str, str]] = []
    if fields[3].isdigit() and _looks_like_host(fields[2]):
        candidates.append((fields[0], fields[1], fields[2], fields[3]))
    if fields[1].isdigit() and _looks_like_host(fields[0]):
        candidates.append((fields[2], fields[3], fields[0], fields[1]))
    if not candidates:
        return None

    username, password, host, port = candidates[0]
    if not 1 <= int(port) <= 65535 or "@" in host or "/" in host:
        return None
    return (
        f"http://{urllib.parse.quote(username, safe='')}:"
        f"{urllib.parse.quote(password, safe='')}@{host}:{port}"
    )


def normalize_proxy_url(proxy: str, *, default_scheme: str = "http") -> str:
    """Normalize URL and provider clipboard proxy representations."""
    text = str(proxy or "").strip()
    if not text:
        return ""
    scheme = str(default_scheme or "http").strip().lower()
    if scheme not in _PROXY_SCHEMES:
        scheme = "http"

    four_field = _four_field_proxy_url(text)
    if four_field:
        return four_field
    if "://" not in text:
        parts = text.rsplit(":", 3)
        if (
            len(parts) == 4
            and parts[3].isdigit()
            and parts[1]
            and parts[2]
            and "@" not in parts[2]
        ):
            username, password, host, port = parts
            if username and host:
                return (
                    f"{scheme}://{urllib.parse.quote(username, safe='')}:"
                    f"{urllib.parse.quote(password, safe='')}@{host}:{port}"
                )
        return f"{scheme}://{text}"

    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() not in _PROXY_SCHEMES:
        return text
    return text


__all__ = ["normalize_proxy_url"]
