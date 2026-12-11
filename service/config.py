"""Runtime configuration for the Spam Guard VietOps microservice."""

from __future__ import annotations

import os
import time

PORT = int(os.environ.get("PORT", "4102"))
HOST = os.environ.get("HOST", "0.0.0.0")
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
SIGNATURE_TOLERANCE_SECONDS = 300

SERVICE_SLUG = os.environ.get("VIETOPS_TOOL_SLUG", "spam-guard")
SERVICE_VERSION = "1.0.0"
STARTED_AT = time.time()

DEFAULT_SHARED_SECRET = "vhmac_spam_guard_demo_secret"

HUB_UI_URL = os.environ.get("HUB_UI_URL", "https://vietops.com").rstrip("/")
HUB_PUBLIC_API_URL = os.environ.get(
    "HUB_PUBLIC_API_URL", "https://api.vietops.com"
).rstrip("/")
HUB_INTERNAL_API_URL = os.environ.get(
    "HUB_INTERNAL_API_URL", "http://supertools-api:4000"
).rstrip("/")

OAUTH_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "vops_client_spam_guard")
OAUTH_CLIENT_SECRET = os.environ.get(
    "OAUTH_CLIENT_SECRET", "vops_secret_spam_guard_demo"
)


def get_shared_secret() -> str:
    return (
        os.environ.get("VIETOPS_SHARED_SECRET")
        or os.environ.get("SHARED_SECRET")
        or DEFAULT_SHARED_SECRET
    )


def oauth_redirect_uri(slug: str | None = None) -> str:
    tool_slug = slug or SERVICE_SLUG
    return f"{HUB_PUBLIC_API_URL}/proxy/{tool_slug}/oauth/callback"
