"""Finding recorder for DAST agents — with exploit evidence and reproduction steps.

Every DAST finding includes:
  - The exact HTTP request that triggered the vulnerability
  - The response that proved it
  - curl commands the customer can paste to reproduce
  - Step-by-step reproduction guide
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import quote

logger = logging.getLogger(__name__)


class DASTFindingsBuffer:
    """Collects findings from a single DAST agent run."""

    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []

    def record(self, params: dict[str, Any]) -> dict[str, Any]:
        """Record a DAST finding with exploit evidence and reproduction steps.

        For non-info findings (actual exploits), evidence is REQUIRED:
        request_url and evidence must be provided. If missing, the tool
        returns an error telling the agent to exploit first.
        """
        severity = str(params.get("severity", "medium")).lower()
        request_url = str(params.get("request_url", ""))
        evidence = str(params.get("evidence", ""))

        # ── Enforce evidence for exploit findings ──
        # Info/recon findings don't need evidence. Exploit findings do.
        if severity != "info" and not request_url:
            return {
                "success": False,
                "data": (
                    "ERROR: Exploit findings MUST include request_url. "
                    "You need to actually SEND the attack payload using http_request first, "
                    "then record the finding with the URL you sent and the response you got. "
                    "Call http_request with the payload, examine the response, then call "
                    "record_finding with request_url, response_status, response_body, and evidence."
                ),
            }

        if severity != "info" and not evidence:
            return {
                "success": False,
                "data": (
                    "ERROR: Exploit findings MUST include evidence. "
                    "What in the response PROVES the exploit worked? "
                    "Examples: 'Response returned 12 records instead of 0', "
                    "'Response body contains /etc/passwd contents', "
                    "'Response contains internal service data from localhost:3000'. "
                    "Examine the response from your http_request and explain what proves it."
                ),
            }
        request_url = str(params.get("request_url", ""))
        request_method = str(params.get("request_method", params.get("method", "GET"))).upper()
        request_headers = params.get("request_headers", "")
        request_body = str(params.get("request_body", ""))
        response_status = 0
        try:
            response_status = int(params.get("response_status", 0))
        except (ValueError, TypeError):
            pass
        response_body = str(params.get("response_body", ""))[:2000]

        # Generate curl command from request data
        curl_cmd = _build_curl_command(
            url=request_url,
            method=request_method,
            headers=request_headers,
            body=request_body,
        )

        # Generate reproduction steps
        repro_steps = _build_reproduction_steps(
            title=str(params.get("title", "")),
            curl_cmd=curl_cmd,
            request_url=request_url,
            request_method=request_method,
            request_body=request_body,
            response_status=response_status,
            response_body=response_body,
            evidence=str(params.get("evidence", "")),
            payload=str(params.get("payload", "")),
        )

        finding = {
            # Core fields
            "title": str(params.get("title", "")),
            "description": str(params.get("description", "")),
            "severity": str(params.get("severity", "medium")).lower(),
            "confidence": _safe_float(params.get("confidence"), 0.8),
            "cwe_id": str(params.get("cwe_id", "")),
            "cwe_name": str(params.get("cwe_name", "")),

            # Endpoint
            "endpoint": str(params.get("endpoint", "")),
            "method": request_method,

            # Exploit evidence
            "request_url": request_url,
            "request_method": request_method,
            "request_headers": str(request_headers),
            "request_body": request_body,
            "response_status": response_status,
            "response_body": response_body,
            "evidence": str(params.get("evidence", "")),
            "payload": str(params.get("payload", "")),

            # Reproduction
            "curl_command": curl_cmd,
            "reproduction_steps": repro_steps,

            # Correlation
            "sast_finding_id": str(params.get("sast_finding_id", "")),
            "correlation_status": "confirmed" if params.get("sast_finding_id") else "dast_only",

            # Remediation
            "remediation": str(params.get("remediation", "")),
            "reasoning": str(params.get("reasoning", "")),
        }

        self.findings.append(finding)
        logger.info(
            f"DAST finding recorded: {finding['title']} "
            f"({finding['severity']}, {finding['correlation_status']})"
        )

        msg = f"Finding recorded: {finding['title']} ({finding['severity']})"
        if severity != "info":
            score, gaps = _repro_completeness(params)
            if gaps:
                msg += (
                    f". Reproduction is {score}/4 complete — missing {', '.join(gaps)}. "
                    "For a repeatable report, re-record this finding including those fields "
                    "(the exact payload, the response status, the response body, and the request body for writes)."
                )
        return {"success": True, "data": msg}

    def __len__(self) -> int:
        return len(self.findings)


def _safe_float(v: Any, default: float = 0.8) -> float:
    """Coerce to float, returning `default` for None/unparseable values.

    Note: a legitimate 0.0 is preserved (unlike a truthiness check).
    """
    if v is None:
        return default
    try:
        return float(v)
    except (ValueError, TypeError):
        return default


def _build_curl_command(
    url: str,
    method: str = "GET",
    headers: Any = "",
    body: str = "",
) -> str:
    """Build a copy-pasteable curl command from request data.

    Adds a sensible Content-Type for request bodies when none is supplied, and
    `-i` so the responder's status/headers are visible when reproducing.
    """
    if not url:
        return ""

    parts = ["curl", "-i", "-s"]
    if method != "GET":
        parts.append(f"-X {method}")

    header_items: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        header_items = [(str(k), str(v)) for k, v in headers.items()]
    elif isinstance(headers, str) and headers.strip():
        try:
            h_dict = json.loads(headers)
            if isinstance(h_dict, dict):
                header_items = [(str(k), str(v)) for k, v in h_dict.items()]
        except (json.JSONDecodeError, TypeError):
            pass

    has_content_type = any(k.lower() == "content-type" for k, _ in header_items)
    for k, v in header_items:
        parts.append(f"-H '{k}: {v}'")

    if body and method in ("POST", "PUT", "PATCH"):
        if not has_content_type:
            ct = "application/json" if body.strip().startswith(("{", "[")) else "application/x-www-form-urlencoded"
            parts.append(f"-H 'Content-Type: {ct}'")
        escaped_body = body.replace("'", "'\\''")
        parts.append(f"-d '{escaped_body}'")

    parts.append(f"'{url}'")
    return " \\\n  ".join(parts)


def _benign_control_url(request_url: str, payload: str) -> str:
    """Best-effort: the same request with the payload swapped for a benign value,
    for the differential control step. Returns '' if we can't derive it."""
    if request_url and payload and payload in request_url:
        # replace either the raw or url-encoded payload with a harmless token
        for form in (payload, quote(payload, safe="")):
            if form in request_url:
                return request_url.replace(form, "benign")
    return ""


def _build_reproduction_steps(
    title: str,
    curl_cmd: str,
    request_url: str,
    request_method: str,
    request_body: str,
    response_status: int,
    response_body: str,
    evidence: str,
    payload: str,
) -> str:
    """Build a detailed, repeatable reproduction guide a customer can follow.

    Includes prerequisites, the exact request, the payload called out, the
    expected result, a differential control step (benign input must NOT show the
    evidence), and impact. Missing data is flagged with [CAPTURE: …] so a thin
    finding is visibly thin rather than silently vague.
    """
    from urllib.parse import urlparse

    def missing(label: str) -> str:
        return f"[CAPTURE: {label} was not recorded — re-run and include it]"

    base = ""
    if request_url:
        p = urlparse(request_url)
        if p.scheme and p.netloc:
            base = f"{p.scheme}://{p.netloc}"

    lines: list[str] = [f"## Reproduction: {title or 'finding'}", ""]

    # Prerequisites
    lines.append("### Prerequisites")
    lines.append(f"- Target base URL: {base or missing('base URL')}")
    lines.append("- A terminal with `curl` (commands below are copy-paste ready)")
    lines.append("- If the endpoint needs auth, add your session cookie/token as a header")
    lines.append("")

    # Step 1 — the exploit request
    lines.append("### Step 1 — Send the exploit request")
    lines.append(f"- Method / URL: `{request_method or 'GET'} {request_url}`" if request_url else f"- {missing('request URL')}")
    lines.append(f"- Payload: `{payload}`" if payload else f"- {missing('the exact payload used')}")
    if request_body:
        lines.append(f"- Request body: `{request_body[:500]}`")
    if curl_cmd:
        lines.append("")
        lines.append("```bash")
        lines.append(curl_cmd)
        lines.append("```")
    lines.append("")

    # Step 2 — expected result
    lines.append("### Step 2 — Confirm the exploit worked")
    lines.append(f"- Expected HTTP status: {response_status}" if response_status else f"- {missing('response status')}")
    lines.append(f"- Proof to look for: {evidence}" if evidence else f"- {missing('what in the response proves it')}")
    if response_body and len(response_body) > 10:
        preview = response_body[:300].replace("\n", " ")
        lines.append(f"- Observed response (excerpt): `{preview}`")
    lines.append("")

    # Step 3 — differential control (makes it a repeatable proof, not a one-off)
    lines.append("### Step 3 — Control test (proves it's the payload, not chance)")
    control = _benign_control_url(request_url, payload)
    if control:
        lines.append("Send the SAME request with a harmless value and confirm the proof is ABSENT:")
        lines.append("")
        lines.append("```bash")
        lines.append(f"curl -i -s '{control}'")
        lines.append("```")
        lines.append("The control response should NOT contain the proof from Step 2.")
    else:
        lines.append("Repeat the request with a benign value in place of the payload; the response "
                     "should NOT contain the Step 2 proof. If it does, the finding is a false positive.")
    lines.append("")

    # Step 4 — why / impact
    lines.append("### Step 4 — Why this is a vulnerability")
    if payload:
        lines.append(f"The payload `{payload}` was processed without proper validation/encoding, "
                     f"so attacker-controlled input reached a dangerous operation.")
    else:
        lines.append("Attacker-controlled input reached a dangerous operation without proper validation.")
    lines.append("")

    return "\n".join(lines)


def _repro_completeness(params: dict[str, Any]) -> tuple[int, list[str]]:
    """Score how reproducible a recorded finding is (0-4) and list what's missing."""
    missing: list[str] = []
    if not str(params.get("payload", "")).strip():
        missing.append("payload")
    if not str(params.get("response_status", "")).strip():
        missing.append("response_status")
    if not str(params.get("response_body", "")).strip():
        missing.append("response_body")
    method = str(params.get("request_method", params.get("method", "GET"))).upper()
    if method in ("POST", "PUT", "PATCH") and not str(params.get("request_body", "")).strip():
        missing.append("request_body")
    score = 4 - len(missing)
    return max(score, 0), missing


async def record_finding(
    params: dict[str, Any],
    buffer: DASTFindingsBuffer,
) -> dict[str, Any]:
    """Record a DAST finding. Called by the agent via ToolExecutor."""
    return buffer.record(params)
