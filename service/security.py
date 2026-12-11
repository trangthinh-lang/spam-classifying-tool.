"""VietOps HMAC-SHA256 & Embed Proxy signature verification and middlewares."""

from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import unquote

from service.config import (
    SERVICE_SLUG,
    SIGNATURE_TOLERANCE_SECONDS,
    allow_direct_ui_api,
    get_shared_secret,
    is_production_secret_configured,
)
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import RouteHandler


def is_fresh_timestamp(value: str) -> bool:
    if not value or not value.isascii() or not value.isdecimal() or len(value) > 12:
        return False
    return abs(int(time.time()) - int(value)) <= SIGNATURE_TOLERANCE_SECONDS


def sign_hmac(payload: str | bytes, timestamp: str, secret: str | None = None) -> str:
    key = (secret if secret is not None else get_shared_secret()).encode("utf-8")
    raw_payload = payload.encode("utf-8") if isinstance(payload, str) else payload
    message = timestamp.encode("ascii", errors="ignore") + b"." + raw_payload
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac(
    payload: str | bytes,
    timestamp: str,
    signature_header: str,
    *,
    secret: str | None = None,
    check_freshness: bool = True,
) -> bool:
    if not timestamp or not signature_header:
        return False
    if check_freshness and not is_fresh_timestamp(timestamp):
        return False
    expected = sign_hmac(payload, timestamp, secret=secret)
    return hmac.compare_digest(expected, signature_header)


def verify_health_headers(
    headers: dict[str, str], *, secret: str | None = None
) -> bool:
    """Verify VietOps Hub health-check HMAC headers (`timestamp.health`)."""
    if headers.get("x-vietops-health-check") != "1":
        return False
    ts = headers.get("x-vietops-timestamp", "")
    sig = headers.get("x-vietops-signature", "")
    return verify_hmac("health", ts, sig, secret=secret)


def verify_proxy_headers(
    headers: dict[str, str],
    *,
    require_proxy_flag: bool = False,
    secret: str | None = None,
) -> bool:
    """Verify VietOps Embed Proxy HMAC signature headers."""
    proxy_flag = headers.get("x-vietops-proxy", "")
    if require_proxy_flag and proxy_flag != "1":
        return False
    if proxy_flag and proxy_flag != "1":
        return False

    slug = headers.get("x-vietops-tool-slug") or SERVICE_SLUG
    user_id = headers.get("x-vietops-user-id", "")
    user_email = headers.get("x-vietops-user-email", "")
    ts = headers.get("x-vietops-timestamp", "")
    proxy_sig = headers.get("x-vietops-proxy-signature", "")
    if not ts or not proxy_sig:
        return False

    payloads = [f"{slug}.{user_id or 'guest'}.{user_email}"]
    if not user_id and user_email:
        payloads.append(f"{slug}.guest.")
    return any(
        verify_hmac(payload, ts, proxy_sig, secret=secret) for payload in payloads
    )


def extract_proxy_context(headers: dict[str, str]) -> dict[str, object]:
    """Extract display metadata and proxy verification state from VietOps headers."""
    slug = headers.get("x-vietops-tool-slug") or SERVICE_SLUG
    user_id = headers.get("x-vietops-user-id", "")
    user_email = headers.get("x-vietops-user-email") or "guest"
    user_name = unquote(headers.get("x-vietops-user-name") or "Guest")
    user_role = headers.get("x-vietops-user-role") or "GUEST"
    return {
        "slug": slug,
        "userId": user_id,
        "userEmail": user_email,
        "userName": user_name,
        "userRole": user_role,
        "isProxyVerified": verify_proxy_headers(headers),
    }


async def require_hmac_signature(
    ctx: RequestContext, call_next: RouteHandler
) -> None:
    """Router middleware enforcing `X-VietOps-Signature` over raw request body."""
    raw_body = await ctx.read_raw_body()
    if raw_body is None:
        return
    sig_ok = verify_hmac(
        raw_body,
        ctx.header("x-vietops-timestamp"),
        ctx.header("x-vietops-signature"),
    )
    if not sig_ok:
        msg = (
            "Invalid X-VietOps-Signature"
            if ctx.language == "en"
            else "Chữ ký X-VietOps-Signature không hợp lệ."
        )
        await ctx.send_json(
            401,
            {
                "status": "error",
                "summary": msg,
                "message": "Invalid X-VietOps-Signature",
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return
    ctx.state["signature_verified"] = True
    await call_next(ctx)


async def require_proxy_in_production(
    ctx: RequestContext, call_next: RouteHandler
) -> None:
    """Enforce VietOps Embed Proxy signature on `/ui/api/*` when deployed with `VIETOPS_SHARED_SECRET`."""
    if is_production_secret_configured() and not allow_direct_ui_api():
        if not verify_proxy_headers(ctx.headers, require_proxy_flag=True):
            msg = (
                "UI API requests must pass through VietOps Embed Proxy."
                if ctx.language == "en"
                else "Yêu cầu giao diện phải đi qua VietOps Embed Proxy."
            )
            await ctx.send_json(
                401,
                {
                    "ok": False,
                    "status": "error",
                    "summary": msg,
                    "error": msg,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
                extra_headers=((b"cache-control", b"no-store"),),
            )
            return
    await call_next(ctx)
