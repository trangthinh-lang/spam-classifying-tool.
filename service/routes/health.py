"""1. Health-check router (GET /health)."""

from __future__ import annotations

import time

from service.config import SERVICE_SLUG, SERVICE_VERSION, STARTED_AT
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.services import get_spam_service

router = Router()


@router.get("/health", alias="health")
async def get_health(ctx: RequestContext) -> None:
    stats = get_spam_service().get_stats()
    await ctx.send_json(
        200,
        {
            "status": "healthy",
            "service": SERVICE_SLUG,
            "version": SERVICE_VERSION,
            "uptimeSeconds": int(time.time() - STARTED_AT),
            "capabilities": ["EMBED_PROXY", "FORM_API", "EXTERNAL_OAUTH"],
            "modelReady": stats["modelReady"],
            "blacklistCount": stats["blacklist"],
            "timestamp": iso_utc_now(),
        },
    )
