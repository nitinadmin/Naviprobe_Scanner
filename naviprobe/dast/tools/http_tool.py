"""HTTP request tool for DAST agents.

Every request goes through ToolExecutor → ScopeValidator before
hitting the network. Supports GET, POST, PUT, DELETE, PATCH with
custom headers, body, and cookies.

Returns structured response data: status, headers, body, timing.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import aiohttp

from naviprobe.shared.container import rewrite_loopback_url, scanner_loopback_reason

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 30
MAX_RESPONSE_BODY = 50_000  # truncate large responses to save tokens

# Headers the scanner identifies itself with
DEFAULT_HEADERS = {
    "User-Agent": "NAVIPROBE-DAST/1.0",
}


def _apply_auth(params: dict[str, Any], auth) -> dict[str, Any]:
    """Merge session auth (headers/cookies/bearer) into a request's params.

    Auth values are defaults; anything the agent set on THIS request wins, so
    auth-boundary testing (e.g. sending no/other token) still works.
    """
    if not auth or not getattr(auth, "is_active", False):
        return params
    params = dict(params)

    def _as_dict(v):
        if isinstance(v, dict):
            return dict(v)
        if isinstance(v, str) and v.strip():
            try:
                d = json.loads(v)
                return d if isinstance(d, dict) else {}
            except (json.JSONDecodeError, TypeError):
                return {}
        return {}

    merged_headers = dict(auth.resolved_headers())
    merged_headers.update(_as_dict(params.get("headers")))
    if merged_headers:
        params["headers"] = merged_headers

    merged_cookies = dict(auth.cookies)
    merged_cookies.update(_as_dict(params.get("cookies")))
    if merged_cookies:
        params["cookies"] = merged_cookies

    return params


async def http_request(params: dict[str, Any]) -> dict[str, Any]:
    """Make an HTTP request and return the structured response.

    Params:
        url:      Target URL (required)
        method:   HTTP method — GET, POST, PUT, DELETE, PATCH (default: GET)
        headers:  Dict of custom headers (optional)
        body:     Request body string (optional, for POST/PUT/PATCH)
        cookies:  Dict of cookies (optional)
        timeout:  Request timeout in seconds (default: 30)
        follow_redirects: Follow 3xx redirects (default: false). Left off so a
                  cross-host redirect can't bypass the scope check; the Location
                  is surfaced instead for the agent to re-request in scope.

    Returns dict with:
        url, method, status, headers, body, timing_ms,
        content_type, content_length, redirect_url
    """
    url = str(params.get("url", ""))
    method = str(params.get("method", "GET")).upper()
    custom_headers = params.get("headers", {})
    body = params.get("body")
    cookies = params.get("cookies", {})
    timeout_secs = int(params.get("timeout", DEFAULT_TIMEOUT))
    # SAFETY: redirects are NOT followed by default. aiohttp follows redirects
    # inside a single request, which would bypass the ScopeValidator in the
    # ToolExecutor — an in-scope host could 3xx-redirect the scanner to an
    # out-of-scope host (e.g. cloud metadata or an internal service). We surface
    # the Location instead so the agent must re-request it, which re-enters the
    # scope-checked executor. Opting back in is possible but discouraged.
    follow_redirects = bool(params.get("follow_redirects", False))

    if not url:
        return {"error": "url is required", "success": False}

    # When running in a container, a loopback target (localhost/127.0.0.1)
    # means the container itself. Rewrite it to host.docker.internal so the
    # request reaches the app running on the developer's machine. This happens
    # AFTER the ToolExecutor's scope check, which still sees the original host,
    # so a scope approving "localhost" keeps working. No-op outside containers
    # and for non-loopback hosts.
    url = rewrite_loopback_url(url)

    # Never let the scanner attack its own loopback (itself). After the rewrite,
    # a loopback host here means the real destination is the NaviProbe container.
    import urllib.parse as _up
    _loop = scanner_loopback_reason(_up.urlparse(url).hostname or "")
    if _loop:
        return {"success": False, "url": url, "method": method, "error": _loop}

    # Merge headers
    headers = {**DEFAULT_HEADERS}
    if isinstance(custom_headers, dict):
        headers.update(custom_headers)

    # Build cookie jar
    jar = aiohttp.CookieJar(unsafe=True)

    timeout = aiohttp.ClientTimeout(total=timeout_secs)

    t0 = time.monotonic()
    try:
        async with aiohttp.ClientSession(
            cookie_jar=jar,
            timeout=timeout,
            headers=headers,
        ) as session:
            # Set cookies
            if isinstance(cookies, dict):
                for name, value in cookies.items():
                    jar.update_cookies({name: str(value)})

            # Prepare request kwargs
            req_kwargs: dict[str, Any] = {
                "allow_redirects": bool(follow_redirects),
            }

            # Add body for methods that support it
            if method in ("POST", "PUT", "PATCH") and body is not None:
                if isinstance(body, dict):
                    req_kwargs["json"] = body
                else:
                    req_kwargs["data"] = str(body)
                    if "Content-Type" not in headers:
                        headers["Content-Type"] = "application/x-www-form-urlencoded"

            async with session.request(method, url, **req_kwargs) as resp:
                timing_ms = int((time.monotonic() - t0) * 1000)

                # Read response body
                try:
                    resp_body = await resp.text(errors="replace")
                except Exception:
                    resp_body = await resp.read()
                    resp_body = resp_body.decode("utf-8", errors="replace")

                # Truncate large bodies
                truncated = False
                if len(resp_body) > MAX_RESPONSE_BODY:
                    resp_body = resp_body[:MAX_RESPONSE_BODY]
                    truncated = True

                # Extract response headers as dict
                resp_headers = dict(resp.headers)

                # Check for redirect. When redirects are not followed (the
                # default), expose the Location header so the agent can decide to
                # re-request it — that re-request goes back through the
                # ScopeValidator, keeping the executor the single enforcement
                # point. `redirect_url` reflects any redirect that WAS followed
                # (only when the caller explicitly opted in).
                redirect_url = str(resp.url) if resp.history else ""
                redirect_location = resp_headers.get("Location", "") if 300 <= resp.status < 400 else ""

                result = {
                    "success": True,
                    "url": url,
                    "method": method,
                    "status": resp.status,
                    "headers": resp_headers,
                    "body": resp_body,
                    "truncated": truncated,
                    "timing_ms": timing_ms,
                    "content_type": resp.content_type or "",
                    "content_length": resp.content_length or len(resp_body),
                    "redirect_url": redirect_url,
                    "redirect_location": redirect_location,
                    "redirects_followed": follow_redirects,
                    "cookies_received": {k: v.value for k, v in resp.cookies.items()},
                }
                if redirect_location and not follow_redirects:
                    result["note"] = (
                        f"Server returned {resp.status} redirect to '{redirect_location}'. "
                        "Redirects are not auto-followed for scope safety — issue a new "
                        "http_request to that URL if it is in scope."
                    )

                logger.debug(
                    f"HTTP {method} {url} → {resp.status} "
                    f"({timing_ms}ms, {len(resp_body)} bytes)"
                )
                return result

    except aiohttp.ClientError as e:
        timing_ms = int((time.monotonic() - t0) * 1000)
        logger.warning(f"HTTP {method} {url} → error: {e} ({timing_ms}ms)")
        return {
            "success": False,
            "url": url,
            "method": method,
            "error": f"Request failed: {e}",
            "timing_ms": timing_ms,
        }
    except TimeoutError:
        timing_ms = int((time.monotonic() - t0) * 1000)
        return {
            "success": False,
            "url": url,
            "method": method,
            "error": f"Request timed out after {timeout_secs}s",
            "timing_ms": timing_ms,
        }
