"""Cooperative scan cancellation.

A scan runs through several orchestrators and many agent iterations. Threading a
"should I stop?" flag through every function signature would be invasive, so the
driver (the API background task) installs a cancellation check in a ContextVar at
the top of the scan, and the agent loop reads it deep down without any parameter
plumbing.

ContextVars propagate down the call stack and are copied into child tasks created
within the scan, so one scan's check is visible everywhere that scan runs and is
isolated from other scans running concurrently in the same process.
"""

from __future__ import annotations

import contextvars
from typing import Callable

_cancel_check: contextvars.ContextVar[Callable[[], bool] | None] = contextvars.ContextVar(
    "naviprobe_cancel_check", default=None
)


def set_cancel_check(fn: Callable[[], bool] | None) -> contextvars.Token:
    """Install the cancellation check for the current scan context.

    Returns a token; pass it to ``reset_cancel_check`` when the scan finishes.
    """
    return _cancel_check.set(fn)


def reset_cancel_check(token: contextvars.Token) -> None:
    try:
        _cancel_check.reset(token)
    except (ValueError, LookupError):
        # Token from a different context (e.g. reset in a child task); ignore.
        pass


def is_cancelled() -> bool:
    """True if the current scan has been asked to stop. Never raises."""
    fn = _cancel_check.get()
    if fn is None:
        return False
    try:
        return bool(fn())
    except Exception:
        return False
