"""Endpoint normalization for SAST↔DAST correlation.

SAST records endpoints like `POST /api/users/{id}`; DAST records them as full
URLs like `http://host:3001/api/users/1`. To correlate them by endpoint we
reduce both to a comparable canonical path: strip method/scheme/host/port, and
collapse dynamic segments (`{id}`, `:id`, numeric ids, UUIDs) to `*`.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

_HEX_ID = re.compile(r"^[0-9a-fA-F]{8,}$")
_UUID = re.compile(r"^[0-9a-fA-F-]{16,}$")


def normalize_endpoint(endpoint: str) -> str:
    """Reduce an endpoint (method+path, path, or full URL) to a canonical path.

    `POST /api/users/{id}` and `http://host:3001/api/users/42` both -> `/api/users/*`.
    Returns "" if no usable path can be extracted.
    """
    if not endpoint:
        return ""
    ep = str(endpoint).strip()

    # "METHOD /path" -> take the last whitespace-separated token (the path/URL)
    tokens = ep.split()
    cand = tokens[-1] if tokens else ep

    # Full URL -> path component only
    if "://" in cand:
        cand = urlparse(cand).path or "/"
    else:
        # strip any query string on a bare path
        cand = cand.split("?", 1)[0]

    segments = []
    for seg in cand.strip("/").split("/"):
        if not seg:
            continue
        if (seg.startswith("{") or seg.startswith(":")
                or seg.isdigit() or _HEX_ID.match(seg) or _UUID.match(seg)):
            segments.append("*")
        else:
            segments.append(seg.lower())
    return "/" + "/".join(segments)


_CWE_CLASS = {
    "89": "sqli", "78": "cmdi", "77": "cmdi", "79": "xss", "22": "path",
    "23": "path", "36": "path", "918": "ssrf", "502": "deser", "611": "xxe",
    "639": "idor", "862": "authz", "863": "authz", "285": "authz",
    "287": "auth", "306": "auth", "307": "auth", "384": "auth", "521": "auth",
    "347": "auth", "798": "secret", "259": "secret", "327": "crypto",
    "328": "crypto", "330": "crypto", "338": "crypto", "94": "codeexec",
    "95": "codeexec", "1321": "protopollution",
}

_TITLE_KEYWORDS = [
    ("sql", "sqli"), ("command inj", "cmdi"), ("os command", "cmdi"),
    ("cross-site script", "xss"), ("xss", "xss"), ("traversal", "path"),
    ("local file", "path"), ("server-side request", "ssrf"), ("ssrf", "ssrf"),
    ("deserial", "deser"), ("insecure direct", "idor"), ("idor", "idor"),
    ("authoriz", "authz"), ("access control", "authz"), ("rate limit", "auth"),
    ("brute", "auth"), ("session", "auth"), ("jwt", "auth"), ("authent", "auth"),
    ("hardcoded", "secret"), ("secret", "secret"), ("weak hash", "crypto"),
    ("md5", "crypto"), ("crypto", "crypto"),
]


def vuln_class(cwe_id: str = "", title: str = "") -> str:
    """Canonical vulnerability class from a CWE id (preferred) or the title.

    Used to gate endpoint-based correlation: two findings at the same endpoint
    only correlate if they're the SAME class of vulnerability. Returns "" when
    the class can't be determined (so we DON'T force a match).
    """
    num = str(cwe_id or "").upper().replace("CWE-", "").strip()
    if num in _CWE_CLASS:
        return _CWE_CLASS[num]
    t = (title or "").lower()
    for kw, cls in _TITLE_KEYWORDS:
        if kw in t:
            return cls
    return ""


def same_vuln_class(cwe_a: str, title_a: str, cwe_b: str, title_b: str) -> bool:
    """True only when both findings resolve to the SAME non-empty class."""
    ca = vuln_class(cwe_a, title_a)
    cb = vuln_class(cwe_b, title_b)
    return bool(ca) and ca == cb
