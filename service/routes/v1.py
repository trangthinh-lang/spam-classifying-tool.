"""2. Headless Execution router (POST /v1/execute, HMAC-signed)."""

from __future__ import annotations

from service.context import RequestContext
from service.router import Router
from service.security import require_hmac_signature
from service.services import get_spam_service

router = Router(prefix="/v1", middlewares=(require_hmac_signature,))


@router.post("/execute", alias="execute")
async def execute_action(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return

    action = str(body.get("action") or "classify")
    input_data = body.get("input") or {}
    if not isinstance(input_data, dict):
        await ctx.send_json(
            400,
            {"status": "error", "action": action, "message": "input must be an object"},
        )
        return

    svc = get_spam_service()
    try:
        if action == "classify":
            output = svc.classify_message(
                sender=str(input_data.get("sender", "")),
                subject=str(input_data.get("subject", "")),
                body=str(input_data.get("body", "")),
                auto_blacklist=bool(input_data.get("autoBlacklist", True)),
            )
        elif action == "batch_classify":
            output = svc.batch_classify(
                input_data.get("messages", []),
                auto_blacklist=bool(input_data.get("autoBlacklist", False)),
            )
        elif action == "blacklist_list":
            output = svc.list_blacklist(
                kind=str(input_data.get("kind", "all")),
                query=str(input_data.get("q", "")),
                limit=int(input_data.get("limit", 50)),
            )
        elif action == "blacklist_add":
            output = svc.add_blacklist(
                str(input_data.get("value", "")),
                reason=str(input_data.get("reason", "Added via /v1/execute")),
                source="v1-execute",
            )
        elif action == "blacklist_remove":
            output = svc.remove_blacklist(str(input_data.get("value", "")))
        elif action == "stats":
            output = svc.get_stats()
        else:
            await ctx.send_json(
                400,
                {
                    "status": "error",
                    "action": action,
                    "message": (
                        "Unsupported action. Use one of: classify, batch_classify, "
                        "blacklist_list, blacklist_add, blacklist_remove, stats."
                    ),
                },
            )
            return

        await ctx.send_json(
            200,
            {
                "status": "ok",
                "action": action,
                "signatureVerified": bool(ctx.state.get("signature_verified")),
                "output": output,
            },
        )
    except (ValueError, TypeError) as exc:
        await ctx.send_json(
            400,
            {"status": "error", "action": action, "message": str(exc)},
        )
