"""Fallback HTML template for GET /ui/oauth/callback."""

from __future__ import annotations

import html
import json
from typing import Any

from service.config import HUB_PUBLIC_API_URL, SERVICE_SLUG


def render_oauth_callback_html(
    result: dict[str, Any], *, slug: str | None = None
) -> str:
    tool_slug = slug or SERVICE_SLUG
    back_url = html.escape(f"{HUB_PUBLIC_API_URL}/proxy/{tool_slug}/", quote=True)
    pretty = html.escape(json.dumps(result, ensure_ascii=False, indent=2))
    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8" />'
        "<title>OAuth2 Verified</title></head>"
        '<body style="font-family:system-ui,sans-serif;padding:24px;background:#fff;color:#000;">'
        "<h3>✓ OAuth2 Verified</h3>"
        f'<pre style="background:#f5f5f5;padding:12px;border:1px solid #ddd;border-radius:8px;overflow:auto;">{pretty}</pre>'
        f'<a href="{back_url}" style="color:#000;font-weight:bold;">← Back to Spam Guard</a>'
        "</body></html>"
    )
