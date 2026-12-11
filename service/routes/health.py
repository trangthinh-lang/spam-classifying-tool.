"""1. Health-check router (GET /health) compliant with VietOps Hub spec."""

from __future__ import annotations

import time

from service.config import (
    SERVICE_SLUG,
    SERVICE_VERSION,
    STARTED_AT,
    allow_public_health,
    is_production_secret_configured,
)
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import verify_health_headers
from service.services import get_spam_service

router = Router()


@router.get("/health", alias="health")
async def get_health(ctx: RequestContext) -> None:
    has_health_headers = bool(
        ctx.header("x-vietops-health-check") or ctx.header("x-vietops-signature")
    )
    must_verify = has_health_headers or (
        is_production_secret_configured() and not allow_public_health()
    )
    if must_verify and not verify_health_headers(ctx.headers):
        summary = (
            "Invalid health check signature."
            if ctx.language == "en"
            else "Chữ ký health check không hợp lệ."
        )
        await ctx.send_json(
            401,
            {
                "status": "error",
                "summary": summary,
                "message": summary,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return

    stats = get_spam_service().get_stats()
    await ctx.send_json(
        200,
        {
            "status": "healthy",
            "service": SERVICE_SLUG,
            "version": SERVICE_VERSION,
            "uptimeSeconds": int(time.time() - STARTED_AT),
            "capabilities": ["FORM_API", "EMBED_PROXY", "EXTERNAL_OAUTH"],
            "modelReady": stats["modelReady"],
            "blacklistCount": stats["blacklist"],
            "timestamp": iso_utc_now(),
        },
    )
