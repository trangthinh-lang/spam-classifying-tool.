"""Domain routers assembled by the application factory."""

from service.router import Router
from service.routes.blacklist import router as blacklist_router
from service.routes.classify import router as classify_router
from service.routes.health import router as health_router
from service.routes.oauth import oauth_api_router, oauth_callback_router
from service.routes.ui import router as ui_router
from service.routes.v1 import router as v1_router

ui_api_router = Router(prefix="/ui/api")
ui_api_router.include_router(classify_router)
ui_api_router.include_router(blacklist_router)
ui_api_router.include_router(oauth_api_router)

__all__ = [
    "blacklist_router",
    "classify_router",
    "health_router",
    "oauth_api_router",
    "oauth_callback_router",
    "ui_api_router",
    "ui_router",
    "v1_router",
]
