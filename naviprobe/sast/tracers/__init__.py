"""Taint-tracer backends, dispatched by language.

Today only Python has a deterministic (AST) backend. Other languages fall back
to LLM-driven tracing guided by per-language sink hints. The tree-sitter backend
(see roadmap) will register additional deterministic languages here.
"""

from naviprobe.sast.tracers.registry import (
    detect_language,
    has_deterministic_tracer,
    sink_hint_message,
)

__all__ = ["detect_language", "has_deterministic_tracer", "sink_hint_message"]
