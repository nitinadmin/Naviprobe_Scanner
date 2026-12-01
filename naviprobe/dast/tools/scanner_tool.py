"""Scanner tool for DAST agents — wraps nmap and nuclei.

Runs external scanners as subprocesses. The target is validated
by ToolExecutor before any scanner is launched.

Scanner binaries are found via ScannerDiscovery which checks
(in order): env vars, .env config, system PATH, common locations.

System requirements (install these on the host):
  nmap:   apt install nmap       / brew install nmap
  nuclei: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
          or download from https://github.com/projectdiscovery/nuclei/releases

Both are optional — the tool returns install instructions if not found.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

from naviprobe.dast.discovery import ScannerDiscovery
from naviprobe.shared.container import (
    rewrite_loopback_host,
    rewrite_loopback_url,
    scanner_loopback_reason,
)

logger = logging.getLogger(__name__)

SCANNER_TIMEOUT = 120  # seconds

# ── Input validation ─────────────────────────────────────────────────────────
# Scanner arguments come from an LLM agent's tool call. Even though we launch
# scanners with create_subprocess_exec (no shell), an argument that begins with
# "-" would be parsed by nmap/nuclei as a *flag* rather than a value — e.g.
# nmap --script (NSE code execution) or -oN/-oG (arbitrary file write). We
# therefore validate every value against a strict allowlist before it can reach
# argv. Anything that doesn't match is rejected, not sanitized.

# A DNS hostname (RFC 1123, also allows single-label docker service names and
# host.docker.internal). Deliberately cannot start with "-".
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
# nmap port spec: digits, commas, hyphens, optional T:/U: protocol prefixes.
_PORTS_RE = re.compile(r"^[TU]?:?[0-9][0-9,\-TU:]*$")
# nuclei -tags value: comma-separated tag words.
_TAGS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9,_\-]*$")


def _valid_host(host: str) -> bool:
    """True if `host` is a syntactically valid IP address or DNS hostname."""
    if not host or host.startswith("-"):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(_HOSTNAME_RE.match(host))


def _parse_target(target: str) -> tuple[str, int | None, str | None]:
    """Return (host, port, error). host/port are validated; error is set on reject.

    Accepts "host", "host:port", or "scheme://host[:port]" with an http(s)
    scheme only. The returned host is guaranteed safe to place in argv.
    """
    host_part = target
    port: int | None = None
    if "://" in target:
        parsed = urlparse(target)
        if parsed.scheme.lower() not in ("http", "https"):
            return "", None, f"Unsupported scheme in target: {parsed.scheme!r}"
        host_part = parsed.hostname or ""
        port = parsed.port
    else:
        # host[:port] — rsplit so IPv6 in brackets is left intact for the caller
        if target.count(":") == 1:
            host_part, _, p = target.partition(":")
            if not p.isdigit():
                return "", None, f"Invalid port in target: {p!r}"
            port = int(p)

    if port is not None and not (1 <= port <= 65535):
        return "", None, f"Port out of range: {port}"
    if not _valid_host(host_part):
        return "", None, f"Invalid target host: {host_part!r}"
    return host_part, port, None


# Module-level discovery instance — initialized lazily
_discovery: ScannerDiscovery | None = None


def _get_discovery() -> ScannerDiscovery:
    """Get or create the scanner discovery instance with config paths."""
    global _discovery
    if _discovery is None:
        # Load config paths from settings
        try:
            from naviprobe.shared.config import settings
            config_paths = {}
            if settings.nmap_path:
                config_paths["nmap"] = settings.nmap_path
            if settings.nuclei_path:
                config_paths["nuclei"] = settings.nuclei_path
            if settings.nikto_path:
                config_paths["nikto"] = settings.nikto_path
            if settings.sqlmap_path:
                config_paths["sqlmap"] = settings.sqlmap_path
            if settings.ffuf_path:
                config_paths["ffuf"] = settings.ffuf_path
            _discovery = ScannerDiscovery(config_paths=config_paths)
        except Exception:
            _discovery = ScannerDiscovery()
    return _discovery


async def _run_subprocess(
    cmd: list[str],
    timeout: int = SCANNER_TIMEOUT,
) -> tuple[int, str, str]:
    """Run a subprocess asynchronously with timeout."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
        return (
            proc.returncode or 0,
            stdout.decode("utf-8", errors="replace"),
            stderr.decode("utf-8", errors="replace"),
        )
    except asyncio.TimeoutError:
        proc.kill()
        return -1, "", f"Scanner timed out after {timeout}s"
    except FileNotFoundError:
        return -1, "", f"Scanner binary not found: {cmd[0]}"


def _parse_nmap_output(output: str) -> list[dict[str, Any]]:
    """Parse nmap text output into structured port/service data.

    Looks for lines like:
      80/tcp   open  http    Apache httpd 2.4.49
      3001/tcp open  http    Node.js Express
    """
    ports = []
    for line in output.splitlines():
        line = line.strip()
        if "/tcp" in line or "/udp" in line:
            parts = line.split(None, 4)
            if len(parts) >= 3:
                port_proto = parts[0]  # "80/tcp"
                state = parts[1]       # "open"
                service = parts[2] if len(parts) > 2 else ""
                version = parts[3] if len(parts) > 3 else ""
                detail = parts[4] if len(parts) > 4 else ""

                port_num, proto = port_proto.split("/", 1)
                ports.append({
                    "port": int(port_num),
                    "protocol": proto,
                    "state": state,
                    "service": service,
                    "version": f"{version} {detail}".strip(),
                })
    return ports


def _parse_nuclei_output(output: str) -> list[dict[str, Any]]:
    """Parse nuclei JSONL output into structured findings."""
    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
            findings.append({
                "template_id": data.get("template-id", ""),
                "name": data.get("info", {}).get("name", ""),
                "severity": data.get("info", {}).get("severity", "unknown"),
                "matched_url": data.get("matched-at", ""),
                "description": data.get("info", {}).get("description", ""),
                "tags": data.get("info", {}).get("tags", []),
                "curl_command": data.get("curl-command", ""),
            })
        except json.JSONDecodeError:
            continue
    return findings


async def run_scanner(params: dict[str, Any]) -> dict[str, Any]:
    """Run a scanner against a target.

    Params:
        scanner:  "nmap" or "nuclei" (required)
        target:   Target host or URL (required)
        ports:    Port range for nmap, e.g. "1-1000" (optional, default: common ports)
        templates: Nuclei template tags, e.g. "cve,oast" (optional)
        timeout:  Scan timeout in seconds (default: 120)

    Returns dict with:
        scanner, target, success, results (parsed output), raw_output
    """
    scanner = str(params.get("scanner", "")).lower()
    target = str(params.get("target", ""))
    timeout = int(params.get("timeout", SCANNER_TIMEOUT))

    # In a container, a loopback target is the container itself — rewrite it to
    # host.docker.internal so the scanner reaches the app on the host. Handles
    # both bare hosts ("localhost") and URLs ("http://localhost:3001"). The
    # scope check in ToolExecutor already ran on the original host. No-op
    # outside containers / for non-loopback targets.
    target = rewrite_loopback_url(target) if "://" in target else rewrite_loopback_host(target)

    if not scanner:
        return {"success": False, "error": "scanner is required (nmap or nuclei)"}
    if not target:
        return {"success": False, "error": "target is required"}
    if scanner not in ("nmap", "nuclei"):
        return {"success": False, "error": f"Unknown scanner: {scanner}. Use 'nmap' or 'nuclei'."}

    # Check if scanner is installed via discovery
    discovery = _get_discovery()
    scanner_path = discovery.find(scanner)

    if not scanner_path:
        return {
            "success": False,
            "error": discovery.install_instructions(scanner),
        }

    # Validate the target before it can reach argv (see helpers above).
    host, port, err = _parse_target(target)
    if err:
        return {"success": False, "error": err}

    # Never let the scanner attack its own loopback (itself).
    _loop = scanner_loopback_reason(host)
    if _loop:
        return {"success": False, "error": _loop}

    if scanner == "nmap":
        ports = str(params.get("ports", "")).strip()
        if ports and not _PORTS_RE.match(ports):
            return {"success": False,
                    "error": f"Invalid ports spec: {ports!r} (allowed: digits, ',', '-', 'T:'/'U:')"}
        cmd = [scanner_path, "-sV", "--open"]
        if ports:
            cmd.extend(["-p", ports])
        else:
            cmd.append("--top-ports=100")
        # "--" ends option parsing; combined with a validated host this closes
        # the argument-injection vector even on nmap builds that honour it.
        cmd.append("--")
        cmd.append(host)

        logger.info(f"Running nmap: {' '.join(cmd)}")
        rc, stdout, stderr = await _run_subprocess(cmd, timeout)

        if rc != 0 and not stdout:
            return {
                "success": False,
                "scanner": "nmap",
                "target": target,
                "error": f"nmap failed (rc={rc}): {stderr[:500]}",
            }

        results = _parse_nmap_output(stdout)
        return {
            "success": True,
            "scanner": "nmap",
            "target": target,
            "port_count": len(results),
            "results": results,
            "raw_output": stdout[:5000],
        }

    elif scanner == "nuclei":
        templates = str(params.get("templates", "")).strip()
        if templates and not _TAGS_RE.match(templates):
            return {"success": False,
                    "error": f"Invalid templates/tags: {templates!r} (allowed: comma-separated tag words)"}
        # Rebuild the URL from the validated host/port so nothing attacker-shaped
        # reaches argv. Preserve the original scheme when one was given.
        scheme = "http"
        if "://" in target:
            scheme = urlparse(target).scheme.lower() or "http"
        authority = f"{host}:{port}" if port else host
        nuclei_target = f"{scheme}://{authority}"

        cmd = [scanner_path, "-u", nuclei_target, "-jsonl", "-silent"]
        if templates:
            cmd.extend(["-tags", templates])

        logger.info(f"Running nuclei: {' '.join(cmd)}")
        rc, stdout, stderr = await _run_subprocess(cmd, timeout)

        results = _parse_nuclei_output(stdout)
        return {
            "success": True,
            "scanner": "nuclei",
            "target": target,
            "finding_count": len(results),
            "results": results,
            "raw_output": stdout[:5000],
        }

    return {"success": False, "error": f"Unexpected scanner: {scanner}"}
