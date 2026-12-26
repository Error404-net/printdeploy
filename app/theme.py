"""Pulls the tenant's brand color and logo from Entra ID company branding (what most admins mean by
"our Microsoft brand"), so the app's buttons and header match it. Cached for a day.

A separate SharePoint tenant theme exists, but reading it needs a SharePoint-scoped token (a
different OAuth resource/audience than Graph), which this app does not request. Out of scope here;
note it as a gap rather than guess at it.
"""
import re
import time

CACHE_SECONDS = 24 * 3600
_cache = {}  # tenant-wide: one admin's token is enough to theme the whole app

DEFAULT = {"color": "#1f5fd1", "logo": None}


def _safe_hex(value):
    return value if isinstance(value, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", value or "") else None


def fetch(graph):
    branding = graph.call("GET", "/organization/branding/localizations/0",
                          params={"$select": "backgroundColor,squareLogoRelativeUrl"}, missing_ok=True) or {}
    color = _safe_hex(branding.get("backgroundColor")) or DEFAULT["color"]
    logo = None
    if branding.get("squareLogoRelativeUrl"):
        resource = "/organization/branding/localizations/0/squareLogo"
        try:
            image = graph.get_binary(resource)
            if image and len(image) < 2_000_000:
                logo = image
        except Exception:
            logo = None  # a missing or odd logo should not break theming
    return {"color": color, "logo": logo}


def current(graph_factory, get_token):
    """Cached (color, logo-as-data-uri-or-None). get_token is called only on a cache miss,
    so a warm cache costs nothing per page (no token acquisition on every request)."""
    now = time.time()
    cached = _cache.get("v")
    if cached and now - cached["at"] < CACHE_SECONDS:
        return cached["color"], cached["logo_uri"]
    token = get_token()
    if not token:
        return DEFAULT["color"], (cached["logo_uri"] if cached else None)
    try:
        found = fetch(graph_factory(token))
    except Exception:
        return DEFAULT["color"], (cached["logo_uri"] if cached else None)
    import base64
    logo_uri = f"data:image/png;base64,{base64.b64encode(found['logo']).decode()}" if found["logo"] else None
    _cache["v"] = {"at": now, "color": found["color"], "logo_uri": logo_uri}
    return found["color"], logo_uri
