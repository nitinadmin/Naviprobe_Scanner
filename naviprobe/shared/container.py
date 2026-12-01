"""Container networking helpers.

Inside a Docker container, ``localhost`` / ``127.0.0.1`` resolve to the
container itself, not to the developer's machine. An app the user runs on
their host (e.g. the demo app on port 3001) is reachable from the container
only via ``host.docker.internal`` (Docker maps it to the host gateway; on
Linux our compose file adds it via ``extra_hosts``).

So a DAST target or agent-generated URL that points at a loopback address
must be rewritten to ``host.docker.internal`` before we actually connect —
otherwise every request fails with "Connection refused". We do this at the
network edge (the HTTP tool and the scanner tool) so it covers the scan
target *and* any loopback URL an agent constructs mid-run.

The scope check runs *before* the rewrite and still sees the original host,
so a scope that approves ``localhost`` keeps working unchanged.
"""

from __future__ import annotations

import os
from functools import lru_cache
from urllib.parse import urlparse, urlunparse

# The DNS name Docker Desktop (and our Linux compose `extra_hosts`) resolves
# to the host machine from inside a container.
DOCKER_HOST_ALIAS = "host.docker.internal"

# Loopback hostnames that mean "this machine" and therefore the *container*
# when running containerized — never the developer's host.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


@lru_cache(maxsize=1)
def in_container() -> bool:
    """Best-effort detection of whether we're running inside a container.

    Overridable with NAVIPROBE_IN_CONTAINER=1/0 for environments (rootless,
    nested) where the heuristics below don't fire. Result is cached — the
    answer can't change over a process's lifetime.
    """
    override = os.environ.get("NAVIPROBE_IN_CONTAINER", "").strip().lower()
    if override in ("1", "true", "yes"):
        return True
    if override in ("0", "false", "no"):
        return False

    # Docker creates this marker file in every container.
    if os.path.exists("/.dockerenv"):
        return True
    # cgroup v1 names the container runtime in the control group paths.
    try:
        with open("/proc/1/cgroup", encoding="utf-8") as fh:
            content = fh.read()
        if any(tok in content for tok in ("docker", "kubepods", "containerd", "podman")):
            return True
    except OSError:
        pass
    return False


def _rewrite_enabled() -> bool:
    """The loopback->host rewrite is a workstation convenience only.

    In hosted (multi-tenant) mode it is disabled: a customer must never be able
    to turn a ``localhost`` target into a request against the production host.
    """
    if not in_container():
        return False
    try:
        from naviprobe.shared.config import settings
        return not settings.public_only_mode
    except Exception:
        # Fail safe: if we can't read config, don't rewrite.
        return False


def rewrite_loopback_host(host: str) -> str:
    """Return ``host.docker.internal`` for a loopback host (workstation mode).

    Any other host (including one already set to the Docker alias) is returned
    unchanged, as is everything when we're not in a container or in hosted mode.
    """
    if not host:
        return host
    if _rewrite_enabled() and host.lower() in LOOPBACK_HOSTS:
        return DOCKER_HOST_ALIAS
    return host


def scanner_loopback_reason(host: str) -> str | None:
    """Reason to refuse, if `host` is the scanner's own loopback.

    Call this at the network edge AFTER the loopback rewrite. In internal mode a
    loopback target is rewritten to the Docker host, so this only fires when the
    final destination really is the NaviProbe container itself (public_only mode,
    or rewrite disabled). Scanning that would mean the scanner attacking its own
    API/services, never a user's target, so it is always refused.
    """
    if host and host.strip().lower() in LOOPBACK_HOSTS:
        return (
            f"Refusing to scan '{host}': that address is the scanner's own "
            f"loopback (the NaviProbe container itself), not a target. Use the "
            f"host's real address — host.docker.internal for an app on the Docker "
            f"host, or the target's LAN IP / hostname."
        )
    return None


def rewrite_loopback_url(url: str) -> str:
    """Rewrite a loopback host inside a URL to the Docker host alias.

    Preserves scheme, port, path, query and fragment. On a URL we can't parse
    (or one with no loopback host), the input is returned unchanged so this is
    always safe to call.
    """
    if not url or not _rewrite_enabled():
        return url
    try:
        parsed = urlparse(url)
    except ValueError:
        return url
    host = parsed.hostname
    if not host or host.lower() not in LOOPBACK_HOSTS:
        return url

    # Rebuild netloc, keeping userinfo and an explicit port if present.
    userinfo = ""
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo += f":{parsed.password}"
        userinfo += "@"
    port = f":{parsed.port}" if parsed.port else ""
    netloc = f"{userinfo}{DOCKER_HOST_ALIAS}{port}"
    return urlunparse(parsed._replace(netloc=netloc))
