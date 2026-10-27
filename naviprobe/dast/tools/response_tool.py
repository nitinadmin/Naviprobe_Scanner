"""Response analysis tool for DAST agents.

Parses an HTTP response for security-relevant information:
  - Security headers present/missing
  - Cookies and their flags (HttpOnly, Secure, SameSite)
  - Links, forms, and input fields (attack surface)
  - Error messages and stack traces (information disclosure)
  - Content type and encoding
"""

from __future__ import annotations

import re
from typing import Any

# Security headers to check
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS — forces HTTPS",
    "Content-Security-Policy": "CSP — restricts resource loading",
    "X-Content-Type-Options": "Prevents MIME type sniffing",
    "X-Frame-Options": "Clickjacking protection",
    "X-XSS-Protection": "Legacy XSS filter",
    "Referrer-Policy": "Controls referrer leakage",
    "Permissions-Policy": "Controls browser feature access",
    "Cross-Origin-Opener-Policy": "Cross-origin isolation",
    "Cross-Origin-Resource-Policy": "Cross-origin resource access",
}

# Patterns that indicate information disclosure
ERROR_PATTERNS = [
    (r"Traceback \(most recent call last\)", "Python stack trace"),
    (r"at .+\(.+:\d+:\d+\)", "Node.js stack trace"),
    (r"java\.\w+\.\w+Exception", "Java exception"),
    (r"Fatal error:.+in .+ on line \d+", "PHP fatal error"),
    (r"Microsoft .+ Error", "ASP.NET error"),
    (r"SQL syntax.*MySQL", "MySQL error disclosure"),
    (r"PostgreSQL.*ERROR", "PostgreSQL error disclosure"),
    (r"ORA-\d{5}", "Oracle error disclosure"),
    (r"sqlite3\.OperationalError", "SQLite error disclosure"),
    (r"password|passwd|secret|api_key|apikey|token", "Potential credential in response"),
]


async def analyze_response(params: dict[str, Any]) -> dict[str, Any]:
    """Analyze an HTTP response for security-relevant information.

    Params:
        status:       HTTP status code (required)
        headers:      Response headers as dict (required)
        body:         Response body string (required)
        url:          The URL this response came from (optional, for context)

    Returns dict with:
        security_headers (present/missing), cookies, forms, links,
        error_disclosures, content_analysis
    """
    status = int(params.get("status", 0))
    headers = params.get("headers", {})
    body = str(params.get("body", ""))
    url = str(params.get("url", ""))

    if not isinstance(headers, dict):
        headers = {}

    result: dict[str, Any] = {
        "success": True,
        "url": url,
        "status": status,
    }

    # ── Security headers ──
    present = {}
    missing = {}
    for header, description in SECURITY_HEADERS.items():
        header_lower = header.lower()
        found = False
        for h in headers:
            if h.lower() == header_lower:
                present[header] = {"value": headers[h], "description": description}
                found = True
                break
        if not found:
            missing[header] = description

    result["security_headers"] = {
        "present": present,
        "missing": missing,
        "score": f"{len(present)}/{len(SECURITY_HEADERS)}",
    }

    # ── Cookies ──
    cookies = []
    for h_name, h_value in headers.items():
        if h_name.lower() == "set-cookie":
            cookie_info = _parse_cookie(h_value)
            cookies.append(cookie_info)
    result["cookies"] = cookies

    # ── Error disclosures ──
    disclosures = []
    for pattern, description in ERROR_PATTERNS:
        matches = re.findall(pattern, body, re.IGNORECASE)
        if matches:
            disclosures.append({
                "type": description,
                "match_count": len(matches),
                "sample": matches[0][:200],
            })
    result["error_disclosures"] = disclosures

    # ── Forms and inputs (attack surface) ──
    forms = _extract_forms(body)
    result["forms"] = forms

    # ── Links ──
    links = _extract_links(body)
    result["links"] = links[:50]  # cap to avoid huge outputs

    # ── Content analysis ──
    content_type = ""
    for h in headers:
        if h.lower() == "content-type":
            content_type = headers[h]
            break

    result["content_analysis"] = {
        "content_type": content_type,
        "body_length": len(body),
        "is_json": "application/json" in content_type.lower(),
        "is_html": "text/html" in content_type.lower(),
        "has_forms": len(forms) > 0,
        "has_error_disclosure": len(disclosures) > 0,
    }

    return result


def _parse_cookie(cookie_str: str) -> dict[str, Any]:
    """Parse a Set-Cookie header into structured data."""
    parts = cookie_str.split(";")
    name_value = parts[0].strip()
    name, _, value = name_value.partition("=")

    flags = {
        "name": name.strip(),
        "value": value[:50] + "..." if len(value) > 50 else value,
        "httponly": False,
        "secure": False,
        "samesite": "",
        "path": "",
        "domain": "",
    }

    for part in parts[1:]:
        part = part.strip().lower()
        if part == "httponly":
            flags["httponly"] = True
        elif part == "secure":
            flags["secure"] = True
        elif part.startswith("samesite="):
            flags["samesite"] = part.split("=", 1)[1]
        elif part.startswith("path="):
            flags["path"] = part.split("=", 1)[1]
        elif part.startswith("domain="):
            flags["domain"] = part.split("=", 1)[1]

    # Security assessment
    issues = []
    if not flags["httponly"]:
        issues.append("Missing HttpOnly flag — cookie accessible via JavaScript")
    if not flags["secure"]:
        issues.append("Missing Secure flag — cookie sent over HTTP")
    if not flags["samesite"]:
        issues.append("Missing SameSite flag — vulnerable to CSRF")

    flags["security_issues"] = issues
    return flags


def _extract_forms(html: str) -> list[dict[str, Any]]:
    """Extract form elements and their inputs from HTML."""
    forms = []

    form_pattern = re.compile(
        r"<form[^>]*>(.*?)</form>",
        re.IGNORECASE | re.DOTALL,
    )

    for match in form_pattern.finditer(html):
        form_html = match.group(0)
        form_tag = match.group(0).split(">")[0]

        # Extract action and method
        action = ""
        method = "GET"
        action_match = re.search(r'action=["\']([^"\']*)["\']', form_tag, re.IGNORECASE)
        if action_match:
            action = action_match.group(1)
        method_match = re.search(r'method=["\']([^"\']*)["\']', form_tag, re.IGNORECASE)
        if method_match:
            method = method_match.group(1).upper()

        # Extract inputs
        inputs = []
        input_pattern = re.compile(
            r"<(?:input|textarea|select)[^>]*>",
            re.IGNORECASE,
        )
        for inp in input_pattern.finditer(form_html):
            inp_tag = inp.group(0)
            inp_name = ""
            inp_type = "text"
            name_match = re.search(r'name=["\']([^"\']*)["\']', inp_tag, re.IGNORECASE)
            if name_match:
                inp_name = name_match.group(1)
            type_match = re.search(r'type=["\']([^"\']*)["\']', inp_tag, re.IGNORECASE)
            if type_match:
                inp_type = type_match.group(1)

            if inp_name:
                inputs.append({"name": inp_name, "type": inp_type})

        forms.append({
            "action": action,
            "method": method,
            "inputs": inputs,
            "input_count": len(inputs),
        })

    return forms


def _extract_links(html: str) -> list[str]:
    """Extract href links from HTML."""
    pattern = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
    links = []
    seen = set()
    for match in pattern.finditer(html):
        href = match.group(1)
        if href not in seen and not href.startswith("#") and not href.startswith("javascript:"):
            links.append(href)
            seen.add(href)
    return links
