"""Generic agent runner — LangGraph StateGraph for SAST and DAST agents.

Used by both SAST and DAST modules. Accepts any ToolSet that
implements definitions(), execute(), and findings_buffer.

Graph structure:
    START → think → (router) → execute_tool → think → ...
                         ↘ done → END
                         ↘ error → END

The AgentState lives in state.py (no 'from __future__ import annotations')
so LangGraph can see the Annotated reducers at runtime.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Literal

from langgraph.graph import END, StateGraph

from naviprobe.llm.client import LLMMessage
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.llm.resilient import (
    BudgetExceededError,
    BudgetTracker,
    ResilientLLMClient,
    RetryConfig,
)
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.agent_state import AgentState
from naviprobe.shared.cancellation import is_cancelled
from naviprobe.shared.context_manager import ContextConfig, ContextManager
from naviprobe.shared.tool_types import AgentResult, ToolDef, ToolSet

logger = logging.getLogger(__name__)

# Re-exported for callers (e.g. sast.agents.runner); defined once in constants.
from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS  # noqa: E402

MAX_JSON_RETRIES = 2

TOOL_FORMAT_INSTRUCTIONS = """
You have access to the following tools. To use a tool, respond with ONLY a JSON object:

{
    "thought": "your reasoning about what to do next",
    "action": "tool_name",
    "params": {"param1": "value1", "param2": "value2"}
}

When you have finished analyzing and recorded all findings, respond with:

{
    "thought": "summary of what I found",
    "action": "done",
    "params": {}
}

CRITICAL RULES:
- Respond with ONLY the JSON object. No markdown fences, no extra text.
- RECORD FINDINGS IMMEDIATELY. The moment you identify a vulnerability, your \
  very next action MUST be record_finding. Do NOT continue analyzing before \
  recording. You have a limited token budget — if it runs out before you \
  record, the finding is LOST.
- If code is safe or a target is not vulnerable, say so in your final thought.
"""


# ─── Helpers ─────────────────────────────────────────────────────────────────


def _build_tools_prompt(tool_defs: list[ToolDef]) -> str:
    lines = ["Available tools:\n"]
    for t in tool_defs:
        params_str = ", ".join(f'{k}: "{v}"' for k, v in t.parameters.items())
        lines.append(f"  {t.name}({params_str})")
        lines.append(f"    {t.description}\n")
    return "\n".join(lines)


def _try_parse_json(raw: str) -> dict[str, Any] | None:
    """Try multiple strategies to extract valid JSON from LLM output."""
    text = raw.strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text).strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

    brace_start = text.find("{")
    if brace_start >= 0:
        depth = 0
        in_string = False
        escape = False
        for i in range(brace_start, len(text)):
            c = text[i]
            if escape:
                escape = False
                continue
            if c == "\\":
                escape = True
                continue
            if c == '"' and not escape:
                in_string = not in_string
                continue
            if in_string:
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[brace_start:i + 1]
                    try:
                        return json.loads(candidate)
                    except json.JSONDecodeError:
                        break

    fixed = re.sub(r",\s*([}\]])", r"\1", text)
    try:
        return json.loads(fixed)
    except json.JSONDecodeError:
        pass

    return None


def _format_observation(result: Any) -> tuple[str, str]:
    """Safely format a tool result into observation string and summary."""
    if not result.success:
        return f"ERROR: {result.error}", f"error: {result.error}"

    data = result.data
    if isinstance(data, str):
        return data, f"{len(data)} chars"
    elif isinstance(data, list):
        obs = json.dumps(data, indent=2, default=str)
        return obs, f"{len(data)} items"
    elif isinstance(data, dict):
        obs = json.dumps(data, indent=2, default=str)
        count = data.get("match_count")
        if count is None:
            count = data.get("trace_count")
        if count is None:
            count = data.get("port_count")
        if count is None:
            count = data.get("finding_count")
        if count is not None:
            return obs, f"{count} results"
        return obs, f"{len(data)} keys"
    else:
        obs = str(data)
        return obs, obs[:80]


# ─── LangGraph nodes ────────────────────────────────────────────────────────


def _make_think_node(resilient, agent_name, run_id, tracker, agent_t0, max_iterations):
    async def think(state: AgentState) -> dict:
        iteration = state["iteration"]
        step = f"[{run_id}] step {iteration + 1}/{max_iterations}"

        # Stop before the next (costly) LLM call if the scan was cancelled.
        if is_cancelled():
            logger.info(f"{step} — cancellation requested, stopping agent")
            return {"status": "cancelled", "error": "Scan cancelled by user"}

        if iteration >= max_iterations:
            return {"status": "error", "error": f"Hit iteration limit ({max_iterations})"}

        logger.info(f"{step} — calling LLM")
        tracker.llm_call_start(agent_name, run_id=run_id)

        msgs = [LLMMessage(role=m["role"], content=m["content"]) for m in state["messages"]]

        try:
            response = await resilient.generate(msgs, temperature=0.0, json_mode=True)
        except BudgetExceededError as e:
            return {"status": "error", "error": f"Budget exceeded: {e}"}
        except Exception as e:
            logger.error(f"{step} — LLM failed: {e}", exc_info=True)
            return {"status": "error", "error": f"LLM call failed: {e}"}

        tracker.llm_call_done(
            agent_name, response.input_tokens, response.output_tokens,
            int((time.monotonic() - agent_t0) * 1000), run_id=run_id,
        )

        raw = response.content.strip()
        action_data = _try_parse_json(raw)

        if action_data is None:
            new_retries = state["json_retries"] + 1
            if new_retries > MAX_JSON_RETRIES:
                return {"status": "error", "error": "Exceeded JSON parse retry limit"}
            new_msgs = list(state["messages"]) + [
                {"role": "assistant", "content": raw},
                {"role": "user", "content": (
                    "Your response was not valid JSON. Respond with ONLY a JSON object: "
                    '{"thought": "...", "action": "tool_name", "params": {...}}'
                )},
            ]
            # Route back to `think` for another attempt. Without an explicit
            # status here the state would inherit "thinking", which the router
            # sends to END — silently killing the whole retry loop after one
            # unparseable response.
            return {
                "status": "retry",
                "messages": new_msgs,
                "json_retries": new_retries,
                "iteration": iteration + 1,
            }

        thought = action_data.get("thought", "")
        action = action_data.get("action", "")
        tracker.agent_thinking(agent_name, thought, iteration + 1, run_id=run_id)

        if action == "done":
            return {"status": "done", "last_action": action_data, "last_raw": raw, "json_retries": 0}

        return {
            "status": "executing",
            "last_action": action_data,
            "last_raw": raw,
            "json_retries": 0,
            "iteration": iteration + 1,
        }
    return think


def _make_execute_node(tools: ToolSet, agent_name: str, run_id: str, tracker: ActivityTracker, ctx: ContextManager):
    async def execute_tool(state: AgentState) -> dict:
        action_data = state["last_action"]
        raw = state["last_raw"]
        action = action_data.get("action", "")
        params = action_data.get("params", {})
        if not isinstance(params, dict):
            params = {}

        tracker.tool_called(agent_name, action, params, run_id=run_id)

        try:
            result = await tools.execute(action, params)
        except Exception as e:
            logger.error(f"[{run_id}] tool {action} crashed: {e}", exc_info=True)
            tracker.tool_result(agent_name, action, False, f"tool error: {e}", run_id=run_id)
            new_msgs = list(state["messages"]) + [
                {"role": "assistant", "content": raw},
                {"role": "user", "content": f"Tool result for {action}:\n\nERROR: {e}"},
            ]
            return {"messages": ctx.compact_if_needed(new_msgs), "status": "thinking"}

        observation, result_summary = _format_observation(result)
        tracker.tool_result(agent_name, action, result.success, result_summary, run_id=run_id)

        if action == "record_finding" and result.success:
            tracker.finding_recorded(
                agent_name, str(params.get("title", "?")), str(params.get("severity", "medium")),
                run_id=run_id,
            )
            # Record the finding as a durable fact so it survives compaction
            ctx.record_fact(
                f"Recorded finding: {params.get('title', '?')} "
                f"[{params.get('severity', 'medium')}] "
                f"at {params.get('file_path', params.get('endpoint', '?'))}"
            )

        if action == "record_validation" and result.success:
            tracker.validation_recorded(
                agent_name,
                str(params.get("finding_id", "?")),
                str(params.get("status", "inconclusive")),
                run_id=run_id,
            )
            ctx.record_fact(
                f"Validated finding {params.get('finding_id', '?')}: "
                f"{params.get('status', 'inconclusive')} — {params.get('rationale', '')}"
            )

        if len(observation) > ctx.config.max_observation_chars:
            observation = observation[:ctx.config.max_observation_chars] + "\n\n... [truncated] ..."

        new_msgs = list(state["messages"]) + [
            {"role": "assistant", "content": raw},
            {"role": "user", "content": f"Tool result for {action}:\n\n{observation}"},
        ]

        # Compact the conversation if it's approaching the context limit
        new_msgs = ctx.compact_if_needed(new_msgs)

        return {
            "messages": new_msgs,
            "findings": list(tools.findings_buffer),
            "status": "thinking",
        }
    return execute_tool


def _router(state: AgentState) -> Literal["think", "execute_tool", "end"]:
    status = state.get("status", "thinking")
    if status in ("done", "error", "cancelled"):
        return "end"
    if status == "executing":
        return "execute_tool"
    if status == "retry":
        return "think"
    return "end"


def _make_post_execute_router(max_iterations: int):
    def _post_execute_router(state: AgentState) -> Literal["think", "end"]:
        # Halt after the current tool call if the scan was cancelled.
        if is_cancelled():
            return "end"
        if state.get("iteration", 0) >= max_iterations:
            return "end"
        return "think"
    return _post_execute_router


def _build_agent_graph(resilient, tools, agent_name, run_id, tracker, agent_t0, max_iterations, ctx):
    graph = StateGraph(AgentState)
    graph.add_node("think", _make_think_node(resilient, agent_name, run_id, tracker, agent_t0, max_iterations))
    graph.add_node("execute_tool", _make_execute_node(tools, agent_name, run_id, tracker, ctx))
    graph.set_entry_point("think")
    graph.add_conditional_edges("think", _router, {"think": "think", "execute_tool": "execute_tool", "end": END})
    graph.add_conditional_edges("execute_tool", _make_post_execute_router(max_iterations), {"think": "think", "end": END})
    return graph


# ─── Public entry point ──────────────────────────────────────────────────────


async def run_agent(
    llm: MeteredLLMClient,
    tools: ToolSet,
    system_prompt: str,
    task: str,
    agent_name: str = "agent",
    tracker: ActivityTracker | None = None,
    retry_config: RetryConfig | None = None,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    context_config: ContextConfig | None = None,
    budget_tracker: "BudgetTracker | None" = None,
) -> AgentResult:
    """Run an agent using LangGraph StateGraph. Works with SAST or DAST tools."""
    import uuid
    agent_run_id = f"{agent_name}-{str(uuid.uuid4())[:4]}"

    _tracker = tracker or ActivityTracker()
    agent_t0 = time.monotonic()
    config = retry_config or RetryConfig()
    resilient = ResilientLLMClient(llm, config=config, budget_tracker=budget_tracker)

    # Context manager keeps the conversation within the model's window
    ctx = ContextManager(config=context_config or ContextConfig())

    logger.info(f"[{agent_run_id}] starting agent run")

    full_system = (
        system_prompt + "\n\n"
        + _build_tools_prompt(tools.definitions()) + "\n"
        + TOOL_FORMAT_INSTRUCTIONS
    )

    initial_state: AgentState = {
        "messages": [
            {"role": "system", "content": full_system},
            {"role": "user", "content": task},
        ],
        "findings": [],
        "iteration": 0,
        "json_retries": 0,
        "status": "thinking",
        "last_action": {},
        "last_raw": "",
        "error": "",
    }

    graph = _build_agent_graph(resilient, tools, agent_name, agent_run_id, _tracker, agent_t0, max_iterations, ctx)
    compiled = graph.compile()

    # Each agent iteration is two LangGraph super-steps (think → execute_tool),
    # so the graph needs a recursion limit of ~2× max_iterations. LangGraph's
    # default of 25 would abort a 25-iteration agent around iteration 12 with a
    # GraphRecursionError. Give headroom for the entry step and final router.
    graph_config = {"recursion_limit": max_iterations * 2 + 5}

    try:
        final_state = await compiled.ainvoke(initial_state, config=graph_config)
    except Exception as e:
        logger.error(f"[{agent_name}] graph execution failed: {e}", exc_info=True)
        duration = time.monotonic() - agent_t0
        all_findings = list(tools.findings_buffer)
        if not all_findings:
            all_findings = _extract_findings_from_messages(
                [LLMMessage(role=m["role"], content=m["content"]) for m in initial_state["messages"]],
                agent_name,
            )
        return AgentResult(
            findings=all_findings,
            usage=llm.get_usage(duration_secs=duration),
            error=f"Graph execution failed: {e}",
            completed=False,
            agent_run_id=agent_run_id,
        )

    duration = time.monotonic() - agent_t0
    usage = llm.get_usage(duration_secs=duration)
    status = final_state.get("status", "unknown")
    error = final_state.get("error", "")
    completed = status == "done"

    all_findings = list(tools.findings_buffer)

    if not completed and not all_findings:
        msgs = [LLMMessage(role=m["role"], content=m["content"]) for m in final_state.get("messages", [])]
        salvaged = _extract_findings_from_messages(msgs, agent_name)
        if salvaged:
            all_findings.extend(salvaged)
            logger.info(f"[{agent_name}] salvaged {len(salvaged)} findings")
            _tracker.tool_result(agent_name, "fallback_extraction", True, f"Salvaged {len(salvaged)} findings", run_id=agent_run_id)
            for s in salvaged:
                _tracker.finding_recorded(agent_name, str(s.get("title", "?")), str(s.get("severity", "medium")), run_id=agent_run_id)

    if not completed and not error:
        error = f"Hit iteration limit ({max_iterations})"

    logger.info(
        f"[{agent_run_id}] {'completed' if completed else 'ended'}: "
        f"{len(all_findings)} findings, {usage.call_count} calls, "
        f"{usage.total_tokens} tokens, ~${usage.estimated_cost_usd:.4f}, {duration:.1f}s"
    )

    # Stamp every finding with the agent_run_id for traceability
    for f in all_findings:
        f["agent_run_id"] = agent_run_id

    return AgentResult(findings=all_findings, usage=usage, error=error, completed=completed, agent_run_id=agent_run_id)


# ─── Fallback finding extractor ──────────────────────────────────────────────


_VULN_KEYWORDS: dict[str, tuple[str, str, str, str]] = {
    "sql injection": ("SQL Injection", "high", "CWE-89", "sql_query"),
    "sqli": ("SQL Injection", "high", "CWE-89", "sql_query"),
    "command injection": ("Command Injection", "critical", "CWE-78", "os_command"),
    "os command": ("Command Injection", "critical", "CWE-78", "os_command"),
    "xss": ("Cross-Site Scripting", "medium", "CWE-79", "html_output"),
    "cross-site scripting": ("Cross-Site Scripting", "medium", "CWE-79", "html_output"),
    "path traversal": ("Path Traversal", "high", "CWE-22", "file_read"),
    "directory traversal": ("Path Traversal", "high", "CWE-22", "file_read"),
    "ssrf": ("Server-Side Request Forgery", "high", "CWE-918", "http_request"),
    "hardcoded secret": ("Hardcoded Secret", "high", "CWE-798", ""),
    "hardcoded password": ("Hardcoded Password", "high", "CWE-798", ""),
    "hardcoded key": ("Hardcoded API Key", "high", "CWE-798", ""),
    "nosql injection": ("NoSQL Injection", "high", "CWE-943", "sql_query"),
    "missing security header": ("Missing Security Header", "low", "CWE-693", ""),
    "information disclosure": ("Information Disclosure", "medium", "CWE-200", ""),
}


def _extract_findings_from_messages(messages, agent_name):
    findings = []
    seen = set()
    for msg in messages:
        if msg.role != "assistant":
            continue
        parsed = _try_parse_json(msg.content)
        if not parsed or not parsed.get("thought"):
            continue
        if parsed.get("action") == "record_finding":
            continue

        thought = parsed["thought"].lower()
        params = parsed.get("params", {})
        if not isinstance(params, dict):
            params = {}
        action = parsed.get("action", "")

        for keyword, (title, severity, cwe, sink_type) in _VULN_KEYWORDS.items():
            if keyword not in thought:
                continue
            file_path = ""
            if action in ("read_source_file", "trace_data_flow", "http_request"):
                file_path = str(params.get("path", params.get("url", "")))
            finding_title = f"{title} in {file_path}" if file_path else title
            if finding_title in seen:
                continue
            seen.add(finding_title)
            findings.append({
                "title": finding_title, "description": f"[Salvaged] {parsed['thought']}",
                "severity": severity, "confidence": 0.6, "cwe_id": cwe, "cwe_name": title,
                "file_path": file_path, "line_number": 0, "code_snippet": "",
                "sink_type": sink_type, "tainted_params": "", "endpoint": "",
                "suggested_payloads": "", "remediation": "",
                "reasoning": f"Budget exhausted. Thought: {parsed['thought']}",
            })
    return findings
