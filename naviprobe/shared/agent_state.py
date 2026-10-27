"""LangGraph agent state — separated to avoid annotations conflict.

This file intentionally does NOT use 'from __future__ import annotations'.
LangGraph inspects Annotated metadata at runtime to find reducers.
The future import turns annotations into strings, hiding the metadata.

Python 3.10+ supports all syntax used here natively.
"""

from typing import Annotated, Any, TypedDict


def _replace(existing: Any, new: Any) -> Any:
    """LangGraph reducer: always replace old value with new.

    Our nodes return complete values (not deltas), so every
    field should overwrite rather than merge/append.
    """
    return new


class AgentState(TypedDict):
    """LangGraph state for a SAST agent run.

    Every field uses _replace so nodes can return partial updates
    without LangGraph trying to concatenate lists or add ints.
    """
    messages: Annotated[list[dict[str, str]], _replace]
    findings: Annotated[list[dict[str, Any]], _replace]
    iteration: Annotated[int, _replace]
    json_retries: Annotated[int, _replace]
    status: Annotated[str, _replace]
    last_action: Annotated[dict[str, Any], _replace]
    last_raw: Annotated[str, _replace]
    error: Annotated[str, _replace]
