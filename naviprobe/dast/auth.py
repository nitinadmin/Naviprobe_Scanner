"""Scripted login for authenticated DAST.

When the scope carries an `auth` block with a `login_url`, this posts the
credentials once before the scan and captures the resulting session (Set-Cookie
cookies and/or a bearer token from the JSON response), returning an AuthConfig
that the executor then attaches to every request.
"""

from __future__ import annotations

import json
import logging

from naviprobe.dast.tools.http_tool import http_request
from naviprobe.shared.contracts import AuthConfig

logger = logging.getLogger(__name__)


def _parse_set_cookie(headers: dict) -> dict[str, str]:
    """Extract cookie name=value pairs from Set-Cookie response header(s)."""
    cookies: dict[str, str] = {}
    raw = ""
    for k, v in (headers or {}).items():
        if k.lower() == "set-cookie":
            raw = v
            break
    if not raw:
        return cookies
    # aiohttp may join multiple Set-Cookie with newlines; handle both.
    for chunk in raw.split("\n"):
        first = chunk.split(";", 1)[0].strip()
        if "=" in first:
            name, _, value = first.partition("=")
            if name.strip():
                cookies[name.strip()] = value.strip()
    return cookies


def _extract_json_field(body: str, dotted: str):
    """Read a value from a JSON body by dotted path, e.g. 'data.token'."""
    try:
        obj = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return None
    for part in dotted.split("."):
        if isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return None
    return obj if isinstance(obj, (str, int)) else None


async def perform_login(auth: AuthConfig) -> AuthConfig:
    """Run the scripted login and return an AuthConfig with the captured session.

    Best-effort: on any failure it logs and returns the original auth (so the
    scan proceeds unauthenticated rather than crashing).
    """
    if not auth or not auth.login_url:
        return auth

    headers = {
        "Content-Type": "application/x-www-form-urlencoded"
        if auth.login_content_type == "form" else "application/json"
    }
    resp = await http_request({
        "url": auth.login_url,
        "method": auth.login_method,
        "headers": headers,
        "body": auth.login_body,
        "follow_redirects": False,
    })

    if not resp.get("success") or int(resp.get("status", 0)) >= 400:
        logger.warning(
            f"Scripted login to {auth.login_url} failed "
            f"(status {resp.get('status')}, {resp.get('error', '')}). "
            f"Proceeding UNAUTHENTICATED."
        )
        return auth

    captured_cookies = _parse_set_cookie(resp.get("headers", {}))
    captured_headers: dict[str, str] = {}
    if auth.token_json_field:
        token = _extract_json_field(str(resp.get("body", "")), auth.token_json_field)
        if token:
            captured_headers[auth.token_header] = f"{auth.token_prefix}{token}"

    if not captured_cookies and not captured_headers:
        logger.warning(
            f"Scripted login to {auth.login_url} returned {resp.get('status')} but no "
            f"session was captured (no Set-Cookie, no token at '{auth.token_json_field}'). "
            f"Proceeding UNAUTHENTICATED."
        )
        return auth

    new_auth = auth.model_copy(deep=True)
    new_auth.cookies = {**auth.cookies, **captured_cookies}
    new_auth.headers = {**auth.headers, **captured_headers}
    logger.info(
        f"Scripted login OK: captured {len(captured_cookies)} cookie(s)"
        + (f" and a {auth.token_header} token" if captured_headers else "")
    )
    return new_auth
