"""1. Lightweight health-check router (GET /health) compliant with VietOps Hub spec."""

from __future__ import annotations

import time

from core.constants import MODEL_PATH
from service.config import (
    SERVICE_VERSION,
    STARTED_AT,
    allow_public_health,
    get_service_slug,
    is_secret_configured,
)
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import verify_health_headers_detailed

router = Router()


@router.get("/health", alias="health")
async def get_health(ctx: RequestContext) -> None:
    has_health_headers = bool(
        ctx.header("x-vietops-health-check") or ctx.header("x-vietops-signature")
    )
    must_verify = has_health_headers or (
        is_secret_configured() and not allow_public_health()
    )
    if must_verify:
        ok, reason = verify_health_headers_detailed(ctx.headers)
        if not ok:
            if reason == "missing_shared_secret":
                summary = (
                    "Missing VIETOPS_SHARED_SECRET configuration."
                    if ctx.language == "en"
                    else "Thiếu cấu hình VIETOPS_SHARED_SECRET."
                )
                status_code = 503
            else:
                summary = (
                    "Invalid health check signature."
                    if ctx.language == "en"
                    else "Chữ ký health check không hợp lệ."
                )
                status_code = 401
            await ctx.send_json(
                status_code,
                {
                    "status": "error",
                    "summary": summary,
                    "message": summary,
                    "reason": reason,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
            )
            return

    await ctx.send_json(
        200,
        {
            "status": "healthy",
            "service": get_service_slug(),
            "version": SERVICE_VERSION,
            "uptimeSeconds": int(time.time() - STARTED_AT),
            "capabilities": ["FORM_API", "EMBED_PROXY", "EXTERNAL_OAUTH"],
            "modelReady": MODEL_PATH.exists(),
            "timestamp": iso_utc_now(),
        },
    )
