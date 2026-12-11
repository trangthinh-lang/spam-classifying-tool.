"""2. Headless Execution router (POST /v1/execute, HMAC-signed, VietOps FORM_API spec)."""

from __future__ import annotations

from typing import Any

from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import require_hmac_signature
from service.services import get_spam_service

router = Router(prefix="/v1", middlewares=(require_hmac_signature,))


def _summarize(action: str, output: Any, lang: str) -> str:
    is_en = lang == "en"
    if action == "classify" and isinstance(output, dict):
        score = float(output.get("risk_score", 0.0)) * 100
        if output.get("is_spam"):
            return (
                f"SPAM detected (risk {score:.1f}%)."
                if is_en
                else f"Phát hiện SPAM (rủi ro {score:.1f}%)."
            )
        return (
            f"Safe message / HAM (risk {score:.1f}%)."
            if is_en
            else f"Tin nhắn an toàn / HAM (rủi ro {score:.1f}%)."
        )
    if action == "batch_classify" and isinstance(output, list):
        spam_count = sum(1 for item in output if isinstance(item, dict) and item.get("is_spam"))
        return (
            f"Classified {len(output)} messages ({spam_count} SPAM)."
            if is_en
            else f"Đã phân loại {len(output)} tin nhắn ({spam_count} SPAM)."
        )
    if action == "blacklist_list" and isinstance(output, dict):
        return (
            f"Blacklist: {output.get('totalEmails', 0)} emails, {output.get('totalDomains', 0)} domains."
            if is_en
            else f"Blacklist: {output.get('totalEmails', 0)} email, {output.get('totalDomains', 0)} tên miền."
        )
    if action == "blacklist_add" and isinstance(output, dict):
        val = output.get("value", "")
        return (
            f"Added '{val}' to blacklist."
            if is_en
            else f"Đã thêm '{val}' vào blacklist."
        )
    if action == "blacklist_remove" and isinstance(output, dict):
        val = output.get("value", "")
        if output.get("removed"):
            return (
                f"Removed '{val}' from blacklist."
                if is_en
                else f"Đã gỡ '{val}' khỏi blacklist."
            )
        return (
            f"'{val}' was not found in blacklist."
            if is_en
            else f"Không tìm thấy '{val}' trong blacklist."
        )
    if action == "stats":
        return (
            "Retrieved Spam Guard model and blacklist statistics."
            if is_en
            else "Đã lấy thống kê mô hình ML và blacklist."
        )
    return "Success" if is_en else "Thành công"


@router.post("/execute", alias="execute")
async def execute_action(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return

    ctx.update_from_payload(body)
    action = str(body.get("action") or "classify")
    input_data = body.get("input") or {}
    if not isinstance(input_data, dict):
        msg = (
            "input must be an object."
            if ctx.language == "en"
            else "Trường input phải là object."
        )
        await ctx.send_json(
            400,
            {
                "status": "error",
                "action": action,
                "summary": msg,
                "message": msg,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return

    svc = get_spam_service()
    try:
        if action in ("classify", "check", "spam_check"):
            sender = (
                input_data.get("sender")
                or input_data.get("email")
                or input_data.get("from")
                or ""
            )
            subject = input_data.get("subject") or input_data.get("title") or ""
            msg_body = (
                input_data.get("body")
                or input_data.get("text")
                or input_data.get("content")
                or input_data.get("message")
                or ""
            )
            output: Any = svc.classify_message(
                sender=str(sender),
                subject=str(subject),
                body=str(msg_body),
                auto_blacklist=bool(input_data.get("autoBlacklist", True)),
            )
            canonical_action = "classify"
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
            canonical_action = action
            msg = (
                "Unsupported action. Use one of: classify, batch_classify, "
                "blacklist_list, blacklist_add, blacklist_remove, stats."
            )
            await ctx.send_json(
                400,
                {
                    "status": "error",
                    "action": action,
                    "summary": msg,
                    "message": msg,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
            )
            return

        await ctx.send_json(
            200,
            {
                "status": "ok",
                "summary": _summarize(
                    canonical_action if action in ("classify", "check", "spam_check") else action,
                    output,
                    ctx.language,
                ),
                "action": action,
                "signatureVerified": bool(ctx.state.get("signature_verified")),
                "output": output,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
    except (ValueError, TypeError) as exc:
        msg = str(exc)
        await ctx.send_json(
            400,
            {
                "status": "error",
                "action": action,
                "summary": msg,
                "message": msg,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
