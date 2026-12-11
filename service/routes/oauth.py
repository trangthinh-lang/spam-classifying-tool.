"""4 & 5. Inline OAuth2 code exchange API and fallback GET callback router."""

from __future__ import annotations

from service.config import oauth_redirect_uri
from service.context import RequestContext
from service.router import Router
from service.services import exchange_oauth_code_for_profile
from service.templates import render_oauth_callback_html

# Mounted under /ui/api -> POST /ui/api/oauth-exchange
oauth_api_router = Router()

# Mounted at root -> GET /ui/oauth/callback & GET /oauth/callback
oauth_callback_router = Router()


@oauth_api_router.post("/oauth-exchange", alias="ui-oauth-exchange")
async def exchange_oauth_inline(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return

    code = str(body.get("code") or "").strip()
    if not code:
        await ctx.send_json(
            400, {"ok": False, "error": "Missing authorization code"}
        )
        return

    redirect_uri = str(body.get("redirectUri") or "") or oauth_redirect_uri(
        ctx.header("x-vietops-tool-slug") or None
    )
    code_verifier = str(
        body.get("codeVerifier") or body.get("code_verifier") or ""
    ).strip() or None
    try:
        result = exchange_oauth_code_for_profile(
            code, redirect_uri, code_verifier=code_verifier
        )
        await ctx.send_json(200, {"ok": True, **result})
    except Exception as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@oauth_callback_router.get("/ui/oauth/callback", alias="ui-oauth-callback")
@oauth_callback_router.get("/oauth/callback", alias="oauth-callback")
async def oauth_fallback_callback(ctx: RequestContext) -> None:
    code = ctx.query_param("code").strip()
    if not code:
        await ctx.send_text(
            "OAuth2 Authorization denied or missing code.", status_code=400
        )
        return

    slug = ctx.header("x-vietops-tool-slug") or None
    redirect_uri = oauth_redirect_uri(slug)
    try:
        result = exchange_oauth_code_for_profile(code, redirect_uri)
        await ctx.send_html(render_oauth_callback_html(result, slug=slug))
    except Exception as exc:
        await ctx.send_text(f"OAuth2 Error: {exc}", status_code=500)
