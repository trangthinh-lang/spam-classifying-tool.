"""VietOps OAuth2 authorization_code exchange service (pure stdlib urllib)."""

from __future__ import annotations

import json
from typing import Any
import urllib.error
import urllib.request

from service.config import (
    HUB_INTERNAL_API_URL,
    OAUTH_CLIENT_ID,
    OAUTH_CLIENT_SECRET,
)


def _post_json(url: str, payload: dict[str, Any], timeout: int = 15) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "VIETOPS-SpamGuard/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"msg": raw or f"HTTP {exc.code}"}
        return exc.code, body


def _get_json(
    url: str, headers: dict[str, str], timeout: int = 15
) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "VIETOPS-SpamGuard/1.0", **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"msg": raw or f"HTTP {exc.code}"}
        return exc.code, body


def exchange_oauth_code_for_profile(
    code: str,
    redirect_uri: str,
    *,
    code_verifier: str | None = None,
) -> dict[str, Any]:
    """Exchange OAuth2 authorization_code (with optional PKCE) for access_token & userinfo."""
    token_payload: dict[str, Any] = {
        "grant_type": "authorization_code",
        "client_id": OAUTH_CLIENT_ID,
        "client_secret": OAUTH_CLIENT_SECRET,
        "code": str(code),
        "redirect_uri": redirect_uri,
    }
    if code_verifier:
        token_payload["code_verifier"] = str(code_verifier)

    status, token_json = _post_json(
        f"{HUB_INTERNAL_API_URL}/v1/oauth/token",
        token_payload,
    )
    access_token = token_json.get("access_token")
    if status >= 400 or not access_token:
        raise RuntimeError(str(token_json.get("msg") or "Token exchange failed"))

    _, user_json = _get_json(
        f"{HUB_INTERNAL_API_URL}/v1/oauth/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    return {
        "userInfo": user_json.get("data") or user_json,
        "tokenMeta": {
            "token_type": token_json.get("token_type"),
            "expires_in": token_json.get("expires_in"),
            "scope": token_json.get("scope"),
            "access_token_preview": f"{str(access_token)[:22]}...",
        },
    }
