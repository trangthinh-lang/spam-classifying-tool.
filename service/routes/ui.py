"""6. Monochrome Light/Dark Embedded Web Interface router (GET /, /ui, /ui/)."""

from __future__ import annotations

from service.context import RequestContext
from service.router import Router
from service.security import extract_proxy_context
from service.templates import render_ui_html

router = Router()


@router.get("/", alias="ui")
@router.get("/ui", alias="ui")
@router.get("/ui/", alias="ui")
async def render_embedded_ui(ctx: RequestContext) -> None:
    proxy_ctx = extract_proxy_context(ctx.headers)
    theme = "dark" if ctx.query_param("theme") == "dark" else "light"
    html_text = render_ui_html(
        lang=ctx.language,
        theme=theme,
        slug=str(proxy_ctx["slug"]),
        user_name=str(proxy_ctx["userName"]),
        user_email=str(proxy_ctx["userEmail"]),
        user_role=str(proxy_ctx["userRole"]),
        is_proxy_verified=bool(proxy_ctx["isProxyVerified"]),
    )
    await ctx.send_html(html_text)
