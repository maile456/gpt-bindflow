"""Protocol-mode browser fingerprint profile.

A single, stable "browser image" used by three layers at once:
1. curl_cffi TLS/HTTP headers;
2. the Sentinel `p` fingerprint array;
3. locale / timezone / screen data echoed back by the SDK.

Rule: stable inside one session, naturally spread across sessions, and never
self-contradictory (UA, Client Hints, navigator.*, screen, timezone must agree).
"""
from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# ---------- curl_cffi impersonation ----------
# curl_cffi ships a Chrome build that matches the UA below closely enough that
# JA3/JA4 + header order stay consistent with the advertised browser.
IMPERSONATE = "chrome136"

CHROME_MAJOR = "136"
CHROME_FULL_VERSION = "136.0.0.0"
SAFARI_WEBKIT_VERSION = "537.36"
MAC_OS_UA_VERSION = "10_15_7"

BROWSER_OS = "macOS"
NAVIGATOR_PLATFORM = "MacIntel"
NAVIGATOR_VENDOR = "Google Inc."
USER_AGENT_DATA_PLATFORM = "macOS"

USER_AGENT = (
    f"Mozilla/5.0 (Macintosh; Intel Mac OS X {MAC_OS_UA_VERSION}) "
    f"AppleWebKit/{SAFARI_WEBKIT_VERSION} (KHTML, like Gecko) "
    f"Chrome/{CHROME_FULL_VERSION} Safari/{SAFARI_WEBKIT_VERSION}"
)

SEC_CH_UA = '"Google Chrome";v="136", "Chromium";v="136", "Not_A Brand";v="24"'
SEC_CH_UA_FULL_VERSION_LIST = (
    '"Google Chrome";v="136.0.0.0", "Chromium";v="136.0.0.0", "Not_A Brand";v="24.0.0.0"'
)
SEC_CH_UA_PLATFORM = '"macOS"'
SEC_CH_UA_PLATFORM_VERSION = '"15.7.0"'
SEC_CH_UA_MOBILE = "?0"
SEC_CH_UA_ARCH = '"arm"'
SEC_CH_UA_BITNESS = '"64"'
SEC_CH_UA_MODEL = '""'

# ---------- locale / timezone ----------
LOCALE_PROFILES: dict[str, dict[str, Any]] = {
    "us": {
        "navigator_language": "en-US",
        "navigator_languages": ["en-US", "en"],
        "accept_language": "en-US,en;q=0.9",
        "timezone_iana": "America/Los_Angeles",
        "timezone_name": "Pacific Daylight Time",
        "utc_offset_minutes": -420,
    },
    "jp": {
        "navigator_language": "ja-JP",
        "navigator_languages": ["ja-JP", "ja"],
        "accept_language": "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
        "timezone_iana": "Asia/Tokyo",
        "timezone_name": "Japan Standard Time",
        "utc_offset_minutes": 540,
    },
    "sg": {
        "navigator_language": "en-SG",
        "navigator_languages": ["en-SG", "en"],
        "accept_language": "en-SG,en-US;q=0.9,en;q=0.8",
        "timezone_iana": "Asia/Singapore",
        "timezone_name": "Singapore Standard Time",
        "utc_offset_minutes": 480,
    },
    "hk": {
        "navigator_language": "zh-HK",
        "navigator_languages": ["zh-HK", "zh-TW", "zh", "en-US"],
        "accept_language": "zh-HK,zh-TW;q=0.9,zh;q=0.8,en-US;q=0.7,en;q=0.6",
        "timezone_iana": "Asia/Hong_Kong",
        "timezone_name": "Hong Kong Standard Time",
        "utc_offset_minutes": 480,
    },
    "tw": {
        "navigator_language": "zh-TW",
        "navigator_languages": ["zh-TW", "zh", "en-US"],
        "accept_language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "timezone_iana": "Asia/Taipei",
        "timezone_name": "Taipei Standard Time",
        "utc_offset_minutes": 480,
    },
    "gb": {
        "navigator_language": "en-GB",
        "navigator_languages": ["en-GB", "en-US", "en"],
        "accept_language": "en-GB,en-US;q=0.9,en;q=0.8",
        "timezone_iana": "Europe/London",
        "timezone_name": "British Summer Time",
        "utc_offset_minutes": 60,
    },
    "de": {
        "navigator_language": "de-DE",
        "navigator_languages": ["de-DE", "de", "en-US", "en"],
        "accept_language": "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
        "timezone_iana": "Europe/Berlin",
        "timezone_name": "Central European Summer Time",
        "utc_offset_minutes": 120,
    },
}
DEFAULT_LOCALE_PROFILE = "us"

# ---------- screen / hardware ----------
SCREEN_PROFILE_POOL = [
    {"screen_width": 1680, "screen_height": 1050, "hardware_concurrency": 6, "device_memory": 8, "js_heap_size_limit": 4395630592, "device_pixel_ratio": 2},
    {"screen_width": 1440, "screen_height": 900, "hardware_concurrency": 8, "device_memory": 8, "js_heap_size_limit": 4294967296, "device_pixel_ratio": 2},
    {"screen_width": 1512, "screen_height": 982, "hardware_concurrency": 8, "device_memory": 8, "js_heap_size_limit": 4294967296, "device_pixel_ratio": 2},
    {"screen_width": 1728, "screen_height": 1117, "hardware_concurrency": 10, "device_memory": 8, "js_heap_size_limit": 4294967296, "device_pixel_ratio": 2},
    {"screen_width": 1920, "screen_height": 1080, "hardware_concurrency": 8, "device_memory": 8, "js_heap_size_limit": 4294967296, "device_pixel_ratio": 1},
    {"screen_width": 2056, "screen_height": 1329, "hardware_concurrency": 12, "device_memory": 8, "js_heap_size_limit": 4294967296, "device_pixel_ratio": 2},
]

# ---------- Sentinel SDK sampling surface ----------
NAVIGATOR_PROTO_SAMPLES = [
    "getBattery-function getBattery() { [native code] }",
    "getGamepads-function getGamepads() { [native code] }",
    "javaEnabled-function javaEnabled() { [native code] }",
    "sendBeacon-function sendBeacon() { [native code] }",
    "vibrate-function vibrate() { [native code] }",
    "login-[object NavigatorLogin]",
    "gpu-[object GPU]",
]

DOCUMENT_KEY_SAMPLES = [
    "currentScript", "scripts", "cookie", "URL", "documentURI", "referrer",
    "title", "characterSet", "charset", "compatMode", "contentType", "readyState",
    "visibilityState", "hidden", "hasFocus", "documentElement", "body",
    "addEventListener", "removeEventListener", "querySelector", "querySelectorAll",
    "getElementById", "getElementsByTagName", "createElement",
]

WINDOW_KEY_SAMPLES = [
    "window", "self", "top", "parent", "frames", "navigator", "screen", "location",
    "localStorage", "sessionStorage", "history", "innerWidth", "innerHeight",
    "outerWidth", "outerHeight", "devicePixelRatio", "chrome", "performance", "crypto",
    "TextEncoder", "URL", "URLSearchParams", "AbortController",
    "locationbar", "scrollX", "scrollY", "ondevicemotion",
    "requestAnimationFrame", "queueMicrotask", "onfocus", "onblur", "onpageshow",
]

WINDOW_FEATURE_FLAGS = {
    "ai": 0,
    "InstallTrigger": 0,
    "cache": 0,
    "data": 0,
    "solana": 0,
    "dump": 0,
    "requestIdleCallback": 1,
}


def script_src_samples(build_version: str) -> list[str]:
    return [
        f"https://sentinel.openai.com/sentinel/{build_version}/sdk.js",
        "https://chatgpt.com/cdn-cgi/challenge-platform/scripts/jsd/api.js?onload=jsdOnload",
        "https://accounts.google.com/gsi/client",
    ]


def _js_date_string(offset_minutes: int, timezone_name: str) -> str:
    """Mimic `new Date().toString()` for the profiled timezone."""
    tz = timezone(timedelta(minutes=offset_minutes))
    now = datetime.now(tz)
    sign = "+" if offset_minutes >= 0 else "-"
    minutes = abs(int(offset_minutes))
    gmt = f"GMT{sign}{minutes // 60:02d}{minutes % 60:02d}"
    return now.strftime(f"%a %b %d %Y %H:%M:%S {gmt} ({timezone_name})")


def build_profile(
    *,
    locale: str | None = None,
    user_agent: str | None = None,
    screen: dict[str, Any] | None = None,
    build_version: str = "",
) -> dict[str, Any]:
    """Build one coherent browser profile for a single protocol session."""
    locale_key = str(locale or DEFAULT_LOCALE_PROFILE).strip().lower() or DEFAULT_LOCALE_PROFILE
    if locale_key not in LOCALE_PROFILES:
        locale_key = DEFAULT_LOCALE_PROFILE
    locale_data = dict(LOCALE_PROFILES[locale_key])
    chosen_screen = dict(screen or random.choice(SCREEN_PROFILE_POOL))

    react_container_key = "__reactContainer$" + uuid.uuid4().hex[:11]
    react_resources_key = "__reactResources$" + react_container_key.split("$", 1)[1]

    profile: dict[str, Any] = {
        "locale_profile": locale_key,
        "browser_family": "chrome",
        "browser_os": BROWSER_OS,
        "user_agent": str(user_agent or USER_AGENT),
        "navigator_platform": NAVIGATOR_PLATFORM,
        "navigator_vendor": NAVIGATOR_VENDOR,
        "user_agent_data_platform": USER_AGENT_DATA_PLATFORM,
        "chrome_major": CHROME_MAJOR,
        "chrome_full_version": CHROME_FULL_VERSION,
        "sec_ch_ua": SEC_CH_UA,
        "sec_ch_ua_mobile": SEC_CH_UA_MOBILE,
        "sec_ch_ua_platform": SEC_CH_UA_PLATFORM,
        "sec_ch_ua_platform_version": SEC_CH_UA_PLATFORM_VERSION,
        "sec_ch_ua_arch": SEC_CH_UA_ARCH,
        "sec_ch_ua_bitness": SEC_CH_UA_BITNESS,
        "sec_ch_ua_model": SEC_CH_UA_MODEL,
        "sec_ch_ua_full_version_list": SEC_CH_UA_FULL_VERSION_LIST,
        "navigator_proto_samples": list(NAVIGATOR_PROTO_SAMPLES),
        "document_key_samples": list(DOCUMENT_KEY_SAMPLES),
        "window_key_samples": list(WINDOW_KEY_SAMPLES),
        "window_feature_flags": dict(WINDOW_FEATURE_FLAGS),
        "script_src_samples": script_src_samples(build_version) if build_version else [
            "https://accounts.google.com/gsi/client",
        ],
        "react_container_key": react_container_key,
        "react_resources_key": react_resources_key,
        "react_listening_key": "_reactListening" + uuid.uuid4().hex[:11],
        "build_id": "",
    }
    profile.update(chosen_screen)
    profile.update({
        "navigator_language": locale_data["navigator_language"],
        "navigator_languages": list(locale_data["navigator_languages"]),
        "accept_language": locale_data["accept_language"],
        "timezone_iana": locale_data["timezone_iana"],
        "timezone_name": locale_data["timezone_name"],
        "timezone_offset_minutes": int(locale_data["utc_offset_minutes"]),
    })
    return profile


def validate_profile(profile: dict[str, Any]) -> list[str]:
    """Return internal contradictions in a profile (used by logs and tests)."""
    issues: list[str] = []
    ua = str(profile.get("user_agent") or "")
    chrome_full = str(profile.get("chrome_full_version") or "")
    if chrome_full and f"Chrome/{chrome_full}" not in ua:
        issues.append("UA 与 chrome_full_version 不一致")
    if "Macintosh; Intel Mac OS X" not in ua:
        issues.append("macOS 画像但 UA 不是 Macintosh")
    if str(profile.get("navigator_platform") or "") != "MacIntel":
        issues.append("macOS 画像但 navigator.platform 不是 MacIntel")
    if "macOS" not in str(profile.get("sec_ch_ua_platform") or ""):
        issues.append("macOS 画像但 sec-ch-ua-platform 不是 macOS")
    language = str(profile.get("navigator_language") or "")
    languages = list(profile.get("navigator_languages") or [])
    if not language:
        issues.append("navigator_language 为空")
    elif language not in languages:
        issues.append("navigator.language 不在 navigator.languages 中")
    return issues


def js_date_string(profile: dict[str, Any]) -> str:
    """`new Date().toString()` value matching the profiled locale."""
    return _js_date_string(
        int(profile.get("timezone_offset_minutes", 0) or 0),
        str(profile.get("timezone_name") or "UTC"),
    )


def js_timezone_offset_minutes(profile: dict[str, Any]) -> int:
    """`new Date().getTimezoneOffset()` (UTC - local, so east-of-UTC is negative)."""
    return -int(profile.get("timezone_offset_minutes", 0) or 0)
