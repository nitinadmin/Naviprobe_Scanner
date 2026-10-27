"""Logging configuration.

Two logging layers:
1. FILE LOG (debug): everything — LLM calls, tool executions, token counts,
   full reasoning traces. Written to ~/.naviprobe/logs/scan-{timestamp}.log
   Always on. This is what you use for debugging.

2. ACTIVITY STREAM (customer-facing): clean, human-readable events shown
   in the CLI. What agent is running, what it's doing, what it found.
   Driven by the ActivityTracker, not the Python logging module.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# NAVIPROBE_LOG_DIR overrides the default — the container points it at the /data
# volume because the home directory is read-only there.
LOG_DIR = Path(os.environ.get("NAVIPROBE_LOG_DIR") or Path.home() / ".naviprobe" / "logs")


def _get_log_path(engagement_id: str = "") -> Path:
    """Generate a log file path for this scan."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    suffix = f"_{engagement_id[:8]}" if engagement_id else ""
    return LOG_DIR / f"scan_{ts}{suffix}.log"


def setup_logging(
    engagement_id: str = "",
    console_level: int = logging.WARNING,
) -> Path:
    """Configure logging for a scan.

    - File handler: DEBUG level, captures everything, written to ~/.naviprobe/logs/
    - Console handler: WARNING+ only (customer shouldn't see debug noise)

    Returns the path to the log file.
    """
    log_path = _get_log_path(engagement_id)

    # Clear any existing handlers on the root logger
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG)

    # ── File handler: DEBUG — captures everything ──
    file_fmt = logging.Formatter(
        fmt="%(asctime)s.%(msecs)03d [%(name)s] %(levelname)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_fmt)
    root.addHandler(file_handler)

    # ── Console handler: WARNING+ only ──
    console_fmt = logging.Formatter("%(levelname)s: %(message)s")
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(console_level)
    console_handler.setFormatter(console_fmt)
    root.addHandler(console_handler)

    # Quiet noisy third-party loggers
    for name in ("httpx", "httpcore", "anthropic", "openai", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)

    logging.getLogger("naviprobe").info(f"Log file: {log_path}")
    return log_path
