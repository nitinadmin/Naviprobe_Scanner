"""Scope validation for DAST — the safety boundary.

Every outbound HTTP request passes through ScopeValidator before
it leaves the scanner. If the request violates the scope, it's
blocked and logged. No exceptions, no overrides, no bypass.

Checks (in order):
  1. Protocol — must be in approved_protocols
  2. Host — must match approved_hosts (exact, wildcard, CIDR, or regex)
  3. Port — must be in approved_ports
  4. Path — must NOT match any excluded_paths pattern (glob or regex)
  5. Method — destructive methods blocked unless allow_destructive_writes
  6. Rate — must not exceed max_request_rate
  7. Time — must not exceed time_budget_seconds

Pattern types (auto-detected by prefix):
  - "juice-shop"            → exact match
  - "*.example.com"         → glob (fnmatch)
  - "10.0.0.0/24"           → CIDR
  - "regex:app-[0-9]+\\..*" → regex (re.fullmatch for hosts, re.search for paths)

Every check is logged. Blocked requests include the reason.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from naviprobe.shared.contracts import TargetScope


def _blocked_ip_class(ip_str: str) -> str | None:
    """Classify an IP as internal/unsafe, or None if it's an ordinary public IP.

    Used by hosted mode to keep a scan from reaching the host or internal
    infrastructure even if the hostname is approved in the scope. The
    link-local range (169.254.0.0/16) covers the cloud metadata endpoint
    169.254.169.254.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local/metadata"
    if ip.is_private:
        return "private/internal"
    if ip.is_reserved:
        return "reserved"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    return None

logger = logging.getLogger(__name__)

DESTRUCTIVE_METHODS = {"PUT", "DELETE", "PATCH"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class ScopeVerdict:
    """Result of a scope check. If blocked, includes the reason."""
    allowed: bool
    reason: str = ""
    check: str = ""   # which check blocked it


@dataclass
class RequestRecord:
    """Logged record of every outbound request attempt."""
    url: str
    method: str
    allowed: bool
    reason: str
    timestamp: float = field(default_factory=time.monotonic)


class RateLimiter:
    """Simple sliding window rate limiter."""

    def __init__(self, max_per_second: int) -> None:
        self.max_per_second = max_per_second
        self._timestamps: list[float] = []

    def check(self) -> bool:
        """Return True if under the rate limit."""
        if self.max_per_second <= 0:
            return True

        now = time.monotonic()
        # Remove timestamps older than 1 second
        self._timestamps = [t for t in self._timestamps if now - t < 1.0]
        return len(self._timestamps) < self.max_per_second

    def record(self) -> None:
        """Record that a request was made."""
        self._timestamps.append(time.monotonic())

    @property
    def current_rate(self) -> int:
        now = time.monotonic()
        return sum(1 for t in self._timestamps if now - t < 1.0)


class ScopeValidator:
    """Validates outbound requests against a TargetScope.

    Usage:
        scope = TargetScope(approved_hosts=["juice-shop"], approved_ports=[3001])
        validator = ScopeValidator(scope)

        verdict = validator.check("http://juice-shop:3001/api/search?q=test", "GET")
        if not verdict.allowed:
            raise PermissionError(f"Scope violation: {verdict.reason}")
    """

    def __init__(self, scope: TargetScope, block_internal_targets: bool | None = None) -> None:
        self.scope = scope
        # In hosted (multi-tenant) mode, reject targets that resolve to an
        # internal/infrastructure address even when the host is approved. When
        # not passed explicitly, read it from settings so every scan picks it up.
        if block_internal_targets is None:
            try:
                from naviprobe.shared.config import settings
                block_internal_targets = settings.public_only_mode
            except Exception:
                block_internal_targets = False
        self._block_internal_targets = bool(block_internal_targets)
        self._rate_limiter = RateLimiter(scope.max_request_rate)
        self._start_time = time.monotonic()
        self._request_log: list[RequestRecord] = []
        self._blocked_count = 0
        self._allowed_count = 0

        # Precompile regex patterns (prefix "regex:") for performance
        self._host_patterns = self._compile_patterns(scope.approved_hosts)
        self._path_patterns = self._compile_patterns(scope.excluded_paths)

    @staticmethod
    def _compile_patterns(patterns: list[str]) -> list[tuple[str, str, re.Pattern | None]]:
        """Precompile pattern list into (raw, type, compiled_regex) tuples.

        Pattern types detected by prefix:
          - "regex:..."  → compiled regex
          - contains /   → CIDR (for hosts) or glob (for paths)
          - contains *?  → glob
          - else         → exact match
        """
        compiled = []
        for pat in patterns:
            if pat.startswith("regex:"):
                expr = pat[6:]  # strip "regex:" prefix
                try:
                    compiled.append((pat, "regex", re.compile(expr)))
                except re.error as e:
                    logger.error(f"Invalid regex in scope '{expr}': {e}")
                    compiled.append((pat, "exact", None))
            elif any(c in pat for c in "*?[]"):
                compiled.append((pat, "glob", None))
            elif "/" in pat and not pat.startswith("/"):
                # CIDR like 10.0.0.0/24 (has / but doesn't start with /)
                compiled.append((pat, "cidr", None))
            else:
                compiled.append((pat, "exact", None))
        return compiled

    def check(self, url: str, method: str = "GET") -> ScopeVerdict:
        """Validate a request against the scope. Returns a verdict."""
        method = method.upper()

        try:
            parsed = urlparse(url)
        except Exception as e:
            return self._block(url, method, "url_parse", f"Invalid URL: {e}")

        # ── 1. Protocol check ──
        protocol = parsed.scheme.lower()
        if not protocol:
            return self._block(url, method, "protocol", "No protocol in URL")
        if protocol not in self.scope.approved_protocols:
            return self._block(
                url, method, "protocol",
                f"Protocol '{protocol}' not in approved: {self.scope.approved_protocols}",
            )

        # ── 2. Host check ──
        host = parsed.hostname or ""
        if not host:
            return self._block(url, method, "host", "No hostname in URL")
        if not self._check_host(host):
            return self._block(
                url, method, "host",
                f"Host '{host}' not in approved: {self.scope.approved_hosts}",
            )

        # ── 2b. Internal-target guard (hosted mode) ──
        # Even an approved host is rejected if it resolves to an internal
        # address, so a hosted customer can't reach the host/infrastructure
        # via a loopback/private/metadata IP (SSRF) or DNS pointed inward.
        if self._block_internal_targets:
            reason = self._internal_target_reason(host)
            if reason:
                return self._block(url, method, "internal_target", reason)

        # ── 3. Port check ──
        port = parsed.port
        if port is None:
            port = 443 if protocol == "https" else 80
        if self.scope.approved_ports and port not in self.scope.approved_ports:
            return self._block(
                url, method, "port",
                f"Port {port} not in approved: {self.scope.approved_ports}",
            )

        # ── 4. Path exclusion check ──
        path = parsed.path or "/"
        for raw_pat, pat_type, compiled in self._path_patterns:
            matched = False
            if pat_type == "regex" and compiled is not None:
                matched = compiled.search(path) is not None
            elif pat_type == "glob":
                matched = fnmatch.fnmatch(path, raw_pat)
            else:
                # Exact or prefix match
                matched = path == raw_pat or path.startswith(raw_pat)

            if matched:
                return self._block(
                    url, method, "path",
                    f"Path '{path}' matches excluded pattern '{raw_pat}'",
                )

        # ── 5. Destructive method check ──
        if method in DESTRUCTIVE_METHODS and not self.scope.allow_destructive_writes:
            return self._block(
                url, method, "method",
                f"Destructive method '{method}' blocked (allow_destructive_writes=false)",
            )

        # ── 6. Rate limit check ──
        if not self._rate_limiter.check():
            return self._block(
                url, method, "rate",
                f"Rate limit exceeded: {self._rate_limiter.current_rate}/{self.scope.max_request_rate} req/s",
            )

        # ── 7. Time budget check ──
        elapsed = time.monotonic() - self._start_time
        if self.scope.time_budget_seconds > 0 and elapsed > self.scope.time_budget_seconds:
            return self._block(
                url, method, "time",
                f"Time budget exceeded: {elapsed:.0f}s / {self.scope.time_budget_seconds}s",
            )

        # ── All checks passed ──
        self._rate_limiter.record()
        self._allowed_count += 1
        self._request_log.append(RequestRecord(
            url=url, method=method, allowed=True, reason="",
        ))
        logger.debug(f"SCOPE ALLOW: {method} {url}")
        return ScopeVerdict(allowed=True)

    def _check_host(self, host: str) -> bool:
        """Check if a host matches any approved host pattern.

        Supports four pattern types:
          - exact:  "juice-shop"
          - glob:   "*.example.com"
          - CIDR:   "10.0.0.0/24"
          - regex:  "regex:app-[0-9]+\\.internal"
        """
        if not self._host_patterns:
            return False

        for raw_pat, pat_type, compiled in self._host_patterns:
            if pat_type == "regex" and compiled is not None:
                if compiled.fullmatch(host):
                    return True

            elif pat_type == "cidr":
                try:
                    network = ipaddress.ip_network(raw_pat, strict=False)
                    host_ip = ipaddress.ip_address(host)
                    if host_ip in network:
                        return True
                except ValueError:
                    pass

            elif pat_type == "glob":
                if fnmatch.fnmatch(host, raw_pat):
                    return True

            else:
                # Exact match
                if host == raw_pat:
                    return True

        return False

    def _internal_target_reason(self, host: str) -> str | None:
        """Return a block reason if `host` is/resolves to an internal address.

        Resolves per request (so DNS that later points inward is caught on the
        next call), handles literal IPs, and fails open on an unresolvable host
        — an unknown name is left for the connection to fail naturally rather
        than wrongly blocked. The actual connection re-resolves independently,
        so this narrows but does not fully close a DNS-rebinding race.
        """
        # Literal IP target?
        cls = _blocked_ip_class(host)
        if cls:
            return (f"Target '{host}' is a {cls} address; blocked in hosted mode "
                    f"to prevent scanning internal/infrastructure hosts.")
        # Hostname — resolve and check every address it maps to.
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            return None
        for info in infos:
            ip = info[4][0]
            cls = _blocked_ip_class(ip)
            if cls:
                return (f"Target '{host}' resolves to a {cls} address ({ip}); "
                        f"blocked in hosted mode to prevent scanning "
                        f"internal/infrastructure hosts.")
        return None

    def _block(self, url: str, method: str, check: str, reason: str) -> ScopeVerdict:
        """Log a blocked request and return the verdict."""
        self._blocked_count += 1
        self._request_log.append(RequestRecord(
            url=url, method=method, allowed=False, reason=reason,
        ))
        logger.warning(f"SCOPE BLOCK [{check}]: {method} {url} — {reason}")
        return ScopeVerdict(allowed=False, reason=reason, check=check)

    @property
    def stats(self) -> dict[str, int]:
        return {
            "total_requests": self._allowed_count + self._blocked_count,
            "allowed": self._allowed_count,
            "blocked": self._blocked_count,
            "current_rate": self._rate_limiter.current_rate,
        }

    @property
    def request_log(self) -> list[RequestRecord]:
        return list(self._request_log)


def load_scope_yaml(path: str) -> TargetScope:
    """Load a TargetScope from a YAML file.

    Example scope.yaml:
        approved_hosts:
          - juice-shop
          - localhost
        approved_ports:
          - 3001
          - 3000
        approved_protocols:
          - http
        excluded_paths:
          - /admin/*
          - /api/internal/*
        max_request_rate: 20
        allow_destructive_writes: false
        time_budget_seconds: 1800
    """
    from pathlib import Path

    import yaml

    content = Path(path).read_text()
    data = yaml.safe_load(content) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Scope file {path} must be a YAML mapping, got {type(data).__name__}")

    return TargetScope(**data)
