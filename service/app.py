"""ASGI application factory wiring all Spam Guard domain routers."""

from __future__ import annotations

from service.router import ASGIApplication
from service.routes import (
    health_router,
    oauth_callback_router,
    ui_api_router,
    ui_router,
    v1_router,
)


def create_app() -> ASGIApplication:
    """Create and configure the ASGI application with all domain routers."""
    application = ASGIApplication()

    # 1. Health Check: GET /health
    application.include_router(health_router)

    # 2. Headless Execution (HMAC-signed): POST /v1/execute
    application.include_router(v1_router)

    # 3 & 4. Proxied UI APIs (/ui/api/classify, /demo, /stats, /blacklist, /oauth-exchange)
    application.include_router(ui_api_router)

    # 5. Fallback GET OAuth2 Callback: GET /ui/oauth/callback
    application.include_router(oauth_callback_router)

    # 6. Monochrome Light/Dark Embedded Web Interface: GET /, /ui, /ui/
    application.include_router(ui_router)

    return application


app = create_app()
