"""Filesystem helpers for user-facing output paths.

Centralizes path handling so ``~`` expansion and parent-directory creation
behave identically for every output the tool writes (--output, --audit, intel
export). Previously only intel export did this, so other writes could silently
fail with FileNotFoundError on a ``~`` path or a missing parent directory.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def resolve_out_path(path: str | Path) -> Path:
    """Expand ``~`` and ensure the parent directory exists. Returns the Path."""
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def write_text_file(path: str | Path, text: str) -> Path:
    """Write text to ``path`` (expanding ``~`` and creating parent dirs)."""
    p = resolve_out_path(path)
    p.write_text(text)
    return p


def write_json_file(path: str | Path, data: Any, *, indent: int = 2) -> Path:
    """Serialize ``data`` to JSON and write it (see :func:`write_text_file`)."""
    return write_text_file(path, json.dumps(data, indent=indent, default=str))
