"""NAVIPROBE CLI — live activity display with file-based debug logging.

The customer sees:
  - Which agent is running
  - What it's thinking (thought summaries)
  - Which tools it's calling
  - Findings as they're discovered
  - Token usage per agent

Debug engineers see:
  - Full LLM request/response payloads in ~/.naviprobe/logs/
  - Full tool I/O
  - Timing for every operation
  - Token cost estimates
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS
from naviprobe.shared.io import write_json_file

if TYPE_CHECKING:
    from naviprobe.llm.resilient import RetryConfig
    from naviprobe.sast.workspace import ScanMode
    from naviprobe.shared.contracts import Engagement
from rich.console import Console
from rich.panel import Panel

from naviprobe.shared.activity import Activity, ActivityTracker, ActivityType
from naviprobe.shared.contracts import EngagementRequest, ScanType, Severity

app = typer.Typer(name="naviprobe", help="AI-powered adversarial security testing")
console = Console()

sast_app = typer.Typer(help="SAST (Static Application Security Testing)")
app.add_typer(sast_app, name="sast")

dast_app = typer.Typer(help="DAST (Dynamic Application Security Testing)")
app.add_typer(dast_app, name="dast")


def _render_preflight(results, title="Preflight") -> None:
    from rich.table import Table
    t = Table(title=title, show_header=True, header_style="bold")
    t.add_column("", width=3)
    t.add_column("Check")
    t.add_column("Detail")
    for r in results:
        color = "green" if r.ok else ("red" if r.fatal else "yellow")
        detail = r.detail + (f"\n[dim]→ {r.hint}[/dim]" if (not r.ok and r.hint) else "")
        t.add_row(f"[{color}]{r.icon}[/{color}]", r.name, detail)
    console.print(t)


def _preflight_gate(results, skip: bool) -> None:
    """Render preflight results; abort the scan if a fatal check failed."""
    from naviprobe.shared.preflight import has_fatal_failure
    _render_preflight(results, "Preflight")
    if has_fatal_failure(results):
        if skip:
            console.print("[yellow]Preflight failed but --skip-preflight set — continuing anyway.[/yellow]")
            return
        console.print(
            "[bold red]Preflight failed — aborting.[/bold red] "
            "Fix the issues above, or re-run with --skip-preflight to try anyway."
        )
        raise typer.Exit(2)


def _apply_cli_auth(scope, bearer, auth_headers, auth_cookies, login_url, login_body) -> None:
    """Build an AuthConfig from CLI flags and merge it onto the scope (CLI wins)."""
    from naviprobe.shared.contracts import AuthConfig
    headers = {}
    for h in (auth_headers or []):
        if ":" in h:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
    cookies = {}
    for c in (auth_cookies or []):
        if "=" in c:
            k, _, v = c.partition("=")
            cookies[k.strip()] = v.strip()
    if not (bearer or headers or cookies or login_url):
        return  # nothing from CLI; leave any scope.yaml auth untouched
    base = scope.auth or AuthConfig()
    merged = base.model_copy(deep=True)
    merged.headers = {**base.headers, **headers}
    merged.cookies = {**base.cookies, **cookies}
    if bearer:
        merged.bearer_token = bearer
    if login_url:
        merged.login_url = login_url
    if login_body:
        merged.login_body = login_body
    scope.auth = merged


@app.command("doctor")
def doctor(
    target: str = typer.Option("", "--target", help="DAST target URL — checks reachability + scope"),
    scope_path: str = typer.Option("", "--scope", help="Scope YAML to validate the target against"),
    repo: str = typer.Option("", "--repo", help="SAST repo path to check"),
) -> None:
    """Preflight diagnostics: LLM credentials, target reachability, scope, repo path."""
    from naviprobe.shared import preflight as pf
    from naviprobe.shared.config import settings

    results = [pf.check_llm(settings)]
    if repo:
        results.append(pf.check_repo(repo))
    if target:
        if scope_path:
            from naviprobe.dast.scope import load_scope_yaml
            try:
                results.append(pf.check_scope(target, load_scope_yaml(scope_path)))
            except Exception as e:
                console.print(f"[yellow]Could not load scope {scope_path}: {e}[/yellow]")
        results.append(pf.check_target_reachable(target))

    _render_preflight(results, "naviprobe doctor")
    if pf.has_fatal_failure(results):
        raise typer.Exit(1)
    console.print("[green]All checks passed.[/green]")


@app.command("worker")
def start_worker(
    worker_id: str = typer.Option("", help="Worker id (default: hostname-random)"),
    count: int = typer.Option(1, help="Number of worker loops to run in this process"),
) -> None:
    """Run a shard worker: pull scan jobs from the queue and execute them.

    Scale out by starting more workers (more processes or more machines) — they
    all pull from the same SQLite-backed queue. Run them as multiple loops in
    one process (--count) rather than separate processes, since SQLite is
    single-writer. Requires a DB-backed API running with QUEUE_ENABLED=1.
    """
    import asyncio

    from naviprobe.db.connection import DatabasePool
    from naviprobe.queue.worker import Worker
    from naviprobe.shared.config import settings

    console.print(Panel(
        f"[bold]NAVIPROBE Worker[/bold]\n"
        f"DB:      {settings.database_url.split('@')[-1]}\n"
        f"Workers: {count}\n"
        f"Poll:    {settings.worker_poll_secs}s",
        title="worker", border_style="cyan",
    ))

    async def _main() -> None:
        db = DatabasePool(
            settings.database_url,
            min_size=settings.db_pool_min, max_size=settings.db_pool_max,
            use_ssl=settings.db_use_ssl,
            ssl_ca_bundle=settings.db_ssl_ca_bundle,
        )
        await db.initialize(run_schema=True)
        workers = [
            Worker(db, worker_id=(f"{worker_id}-{i}" if worker_id and count > 1 else worker_id),
                   poll_interval=settings.worker_poll_secs,
                   stale_timeout_secs=settings.job_stale_secs)
            for i in range(count)
        ]
        try:
            await asyncio.gather(*(w.run_forever() for w in workers))
        finally:
            await db.close()

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        console.print("\n[dim]Worker stopped.[/dim]")


@app.command("api")
def start_api(
    host: str = typer.Option("127.0.0.1", help="Bind host (use 0.0.0.0 only inside a container)"),
    port: int = typer.Option(8000, help="Bind port"),
    reload: bool = typer.Option(False, help="Auto-reload on code changes"),
) -> None:
    """Start the NAVIPROBE API server + dashboard."""
    import uvicorn

    console.print(Panel(
        f"[bold]NAVIPROBE API Server[/bold]\n"
        f"Dashboard: http://localhost:{port}\n"
        f"API docs:  http://localhost:{port}/docs\n"
        f"Health:    http://localhost:{port}/api/health\n"
        f"Auth:      bearer token from NAVIPROBE_API_TOKEN (or see startup log)",
        title="🛡️  NAVIPROBE API",
        border_style="blue",
    ))

    uvicorn.run(
        "naviprobe.api.app:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )

SEVERITY_COLORS = {
    Severity.CRITICAL: "red bold",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}

AGENT_ICONS = {
    "injection_tracer": "💉",
    "secrets_scanner": "🔑",
    "dependency_auditor": "📦",
}


def _build_activity_listener(verbose: bool) -> ActivityTracker:
    """Build an activity tracker with a CLI listener that renders live events."""
    tracker = ActivityTracker()

    def on_activity(event: Activity) -> None:
        t = event.type
        agent_icon = AGENT_ICONS.get(event.agent, "🔍")

        if t == ActivityType.SCAN_STARTED:
            pass  # already shown in the header panel

        elif t == ActivityType.AGENT_STARTED:
            console.print(f"\n{agent_icon} [bold cyan]{event.agent}[/bold cyan]")
            console.print(f"  [dim]{'─' * 50}[/dim]")

        elif t == ActivityType.AGENT_THINKING:
            # Show the thought — truncated for non-verbose
            thought = event.message
            if not verbose and len(thought) > 120:
                thought = thought[:120] + "..."
            console.print(f"  [italic dim]💭 {thought}[/italic dim]")

        elif t == ActivityType.TOOL_CALLED:
            console.print(f"  [blue]{event.message}[/blue]")

        elif t == ActivityType.TOOL_RESULT:
            if event.data.get("success"):
                console.print(f"  [dim]{event.message}[/dim]")
            else:
                console.print(f"  [red]{event.message}[/red]")

        elif t == ActivityType.FINDING_RECORDED:
            severity = event.data.get("severity", "medium")
            color = {
                "critical": "red bold",
                "high": "red",
                "medium": "yellow",
                "low": "blue",
            }.get(severity, "white")
            console.print(f"  [{color}]{event.message}[/{color}]")

        elif t == ActivityType.LLM_CALL_DONE:
            if verbose:
                console.print(f"  [dim]{event.message}[/dim]")

        elif t == ActivityType.AGENT_COMPLETED:
            count = event.data.get("finding_count", 0)
            label = "finding" if count == 1 else "findings"
            console.print(f"  [green]✓ Done — {count} {label}[/green]\n")

        elif t == ActivityType.SCAN_COMPLETED:
            pass  # handled in the summary panel

        elif t == ActivityType.SCAN_FAILED:
            console.print(f"\n  [red bold]✗ {event.message}[/red bold]")

    tracker.on_activity(on_activity)
    return tracker


@sast_app.command("scan")
def sast_scan(
    repo: str = typer.Option(..., help="Path to the repository to scan"),
    agents: str = typer.Option("", help="Comma-separated agent names (default: all)"),
    output: str = typer.Option("", help="Write findings to JSON file"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show LLM reasoning + token usage"),
    mode: str = typer.Option("full", help="Scan mode: 'full' (all files) or 'quick' (changed only)"),
    git_ref: str = typer.Option("HEAD~1", help="Git ref for quick scan diff"),
    export_intel: str = typer.Option("", "--export-intel", help="Export SAST→DAST intel to JSON"),
    budget: int = typer.Option(0, help="Token budget (0 = unlimited)"),
    cost_budget: float = typer.Option(0.0, "--cost-budget", help="Cost budget in USD (0 = unlimited)"),
    timeout: float = typer.Option(120.0, help="Per-LLM-call timeout in seconds"),
    max_retries: int = typer.Option(3, "--max-retries", help="Max retries per LLM call"),
    max_iterations: int = typer.Option(25, "--max-iterations", help="Max agent iterations per agent (default 25)"),
    validate: bool = typer.Option(True, "--validate/--no-validate", help="Run the adversarial validator over findings (default on)"),
    skip_preflight: bool = typer.Option(False, "--skip-preflight", help="Skip preflight checks (LLM key, repo path)"),
    db: bool = typer.Option(False, "--db", help="Persist findings to the local SQLite database"),
) -> None:
    """Run a SAST scan against a codebase."""
    from naviprobe.llm.resilient import RetryConfig
    from naviprobe.sast.workspace import ScanMode
    from naviprobe.shared.logging_config import setup_logging

    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        console.print(f"[red]Error:[/red] {repo} is not a directory")
        raise typer.Exit(1)

    # Parse scan mode
    try:
        scan_mode = ScanMode(mode.lower())
    except ValueError:
        console.print(f"[red]Error:[/red] invalid mode '{mode}'. Use 'full' or 'quick'.")
        raise typer.Exit(1)

    # Build retry config from CLI args
    retry_config = RetryConfig(
        max_retries=max_retries,
        timeout_secs=timeout,
        token_budget=budget,
        cost_budget_usd=cost_budget,
    )

    # Set up file logging (always captures everything to ~/.naviprobe/logs/)
    log_path = setup_logging()

    # Build header info
    mode_label = scan_mode.value.upper()
    if scan_mode == ScanMode.QUICK:
        mode_label += f" (ref: {git_ref})"

    budget_label = "unlimited"
    if budget > 0:
        budget_label = f"{budget:,} tokens"
    elif cost_budget > 0:
        budget_label = f"${cost_budget:.2f}"

    console.print(Panel(
        f"[bold]NAVIPROBE SAST Scanner[/bold]\n"
        f"Target:  {repo_path}\n"
        f"Mode:    {mode_label}\n"
        f"Agents:  {agents or 'all 7 (injection, secrets, deps, access-control, crypto, auth, integrity)'}\n"
        f"Budget:  {budget_label}\n"
        f"Retries: {max_retries} / Timeout: {timeout}s\n"
        f"DB:      {'enabled' if db else 'off (use --db to persist)'}\n"
        f"Log:     {log_path}",
        title="🛡️  NAVIPROBE",
        border_style="blue",
    ))

    # Build the activity tracker with CLI listener
    tracker = _build_activity_listener(verbose)

    # ── Interactive project mapping ──
    from naviprobe.sast.mapper import ProjectMapper
    mapper = ProjectMapper(str(repo_path))
    project = mapper.analyze()

    console.print(f"\n[bold]Project Analysis[/bold] — {project.framework or 'Unknown framework'}")
    console.print(f"  Total files: {project.total_files:,} | Source files: {project.total_source_files:,}\n")

    # Build the directory table
    from rich.table import Table
    table = Table(show_header=True, header_style="bold", pad_edge=False, box=None)
    table.add_column("#", style="dim", width=3)
    table.add_column("Directory", min_width=25)
    table.add_column("Category", width=12)
    table.add_column("Files", justify="right", width=7)
    table.add_column("Source", justify="right", width=7)
    table.add_column("Scan?", width=6)

    # Sort: recommended first, then by path
    sorted_dirs = sorted(
        project.directories.values(),
        key=lambda d: (not d.recommended, d.path),
    )

    dir_index: dict[int, str] = {}
    idx = 0
    for info in sorted_dirs:
        if info.path == ".":
            continue
        if info.depth > 1:
            continue
        idx += 1
        dir_index[idx] = info.path

        cat_colors = {
            "routes": "green bold",
            "source": "green",
            "config": "cyan",
            "test": "yellow",
            "library": "red",
            "generated": "red",
            "assets": "dim",
            "docs": "dim",
            "unknown": "white",
        }
        cat_color = cat_colors.get(info.category.value, "white")
        scan_marker = "[green]✓[/green]" if info.recommended else "[dim]–[/dim]"

        table.add_row(
            str(idx),
            f"{'  ' * info.depth}{info.path}/",
            f"[{cat_color}]{info.category.value}[/{cat_color}]",
            str(info.file_count),
            str(info.source_count),
            scan_marker,
        )

    console.print(table)

    # Ask user which directories to scan
    console.print("\n[bold]Enter directory numbers to scan[/bold] (comma-separated)")
    console.print("[dim]  Press Enter to accept recommended (✓), 'all' for everything, or e.g. '1,3,5'[/dim]")

    try:
        choice = input("\n  → ").strip()
    except (EOFError, KeyboardInterrupt):
        choice = ""

    if choice.lower() == "all":
        selected_dirs = [info.path for info in sorted_dirs if info.path != "."]
        console.print(f"  [cyan]Scanning all {len(selected_dirs)} directories[/cyan]")
    elif choice == "":
        selected_dirs = [info.path for info in sorted_dirs if info.recommended and info.path != "."]
        console.print(f"  [cyan]Scanning {len(selected_dirs)} recommended directories[/cyan]")
    else:
        selected_dirs = []
        for part in choice.split(","):
            part = part.strip()
            if part.isdigit() and int(part) in dir_index:
                selected_dirs.append(dir_index[int(part)])
            elif part in [d.path for d in sorted_dirs]:
                selected_dirs.append(part)
        console.print(f"  [cyan]Scanning {len(selected_dirs)} directories: {', '.join(selected_dirs)}[/cyan]")

    if not selected_dirs:
        console.print("[yellow]No directories selected. Exiting.[/yellow]")
        raise typer.Exit(0)

    # Get scoped file list
    scoped_files = mapper.get_files(selected_dirs)
    console.print(f"  [dim]{len(scoped_files)} files in scope[/dim]\n")

    agent_list = [a.strip() for a in agents.split(",") if a.strip()] or None
    request = EngagementRequest(scan_type=ScanType.SAST_FULL, repo_path=str(repo_path))

    from naviprobe.shared import preflight as pf
    from naviprobe.shared.config import settings
    _preflight_gate(pf.run_sast_preflight(str(repo_path), settings), skip_preflight)

    try:
        engagement = asyncio.run(_run_scan(
            request, agent_list, tracker, scan_mode, git_ref,
            retry_config, export_intel, db, max_iterations,
            scoped_files, validate,
        ))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled.[/yellow]")
        raise typer.Exit(130)
    # ── Findings detail ──
    _display_findings(engagement.findings, verbose)

    # ── Summary panel ──
    counts: dict[str, int] = {}
    for f in engagement.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    duration = ""
    if engagement.started_at and engagement.completed_at:
        secs = (engagement.completed_at - engagement.started_at).total_seconds()
        duration = f" in {secs:.1f}s"

    summary_parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in counts:
            summary_parts.append(f"{counts[sev]} {sev}")

    has_severe = counts.get("critical", 0) > 0 or counts.get("high", 0) > 0

    # Build the summary with token usage
    usage = engagement.usage
    summary_lines = [
        f"[bold]{len(engagement.findings)} findings[/bold]{duration}",
        ", ".join(summary_parts) if summary_parts else "No vulnerabilities found ✓",
    ]

    if scan_mode == ScanMode.QUICK:
        summary_lines.append(f"[dim]Scan mode: quick (ref: {git_ref})[/dim]")

    if usage.total_llm_calls > 0:
        summary_lines.append("")
        summary_lines.append("[bold]Token Usage[/bold]")
        summary_lines.append(
            f"  Total:  {usage.total_tokens:,} tokens "
            f"({usage.total_input_tokens:,} in / {usage.total_output_tokens:,} out) "
            f"across {usage.total_llm_calls} LLM calls"
        )
        summary_lines.append(f"  Cost:   ~${usage.estimated_cost_usd:.4f}")
        if usage.agents:
            summary_lines.append("")
            for au in usage.agents:
                summary_lines.append(
                    f"  [dim]{au.agent_name:20s}  "
                    f"{au.total_tokens:>8,} tokens  "
                    f"{au.call_count:>2} calls  "
                    f"~${au.estimated_cost_usd:.4f}  "
                    f"{au.duration_secs:.1f}s[/dim]"
                )

    if export_intel:
        _intel_p = Path(export_intel).expanduser()
        if _intel_p.is_file():
            summary_lines.append(
                f"\n[dim]SAST intel exported: {_intel_p.resolve()} "
                f"({_intel_p.stat().st_size:,} bytes)[/dim]"
            )
        else:
            summary_lines.append(
                f"\n[yellow]⚠ SAST intel NOT written to {_intel_p} — "
                f"check the log above for an export error.[/yellow]"
            )

    # Show incomplete / crashed / skipped agents
    incomplete = [log for log in engagement.agent_log
                  if "INCOMPLETE" in log or "CRASHED" in log or "Ignored unknown" in log]
    if incomplete:
        summary_lines.append("")
        summary_lines.append("[yellow bold]Warnings[/yellow bold]")
        for log in incomplete:
            summary_lines.append(f"  [yellow]{log}[/yellow]")

    summary_lines.append(f"\n[dim]Full debug log: {log_path}[/dim]")

    console.print(Panel(
        "\n".join(summary_lines),
        title="Scan Complete",
        border_style="red" if has_severe else "green",
    ))

    # ── JSON output (includes usage for billing) ──
    if output:
        output_data = {
            "engagement_id": engagement.id,
            "status": engagement.status.value,
            "scan_mode": scan_mode.value,
            "findings": [f.model_dump(mode="json") for f in engagement.findings],
            "usage": {
                "total_input_tokens": usage.total_input_tokens,
                "total_output_tokens": usage.total_output_tokens,
                "total_tokens": usage.total_tokens,
                "total_llm_calls": usage.total_llm_calls,
                "estimated_cost_usd": round(usage.estimated_cost_usd, 6),
                "duration_secs": round(usage.total_duration_secs, 2),
                "agents": [
                    {
                        "agent_name": au.agent_name,
                        "input_tokens": au.input_tokens,
                        "output_tokens": au.output_tokens,
                        "total_tokens": au.total_tokens,
                        "call_count": au.call_count,
                        "estimated_cost_usd": round(au.estimated_cost_usd, 6),
                        "duration_secs": round(au.duration_secs, 2),
                        "calls": [
                            {
                                "call_id": c.call_id,
                                "model": c.model,
                                "input_tokens": c.input_tokens,
                                "output_tokens": c.output_tokens,
                                "total_tokens": c.total_tokens,
                                "latency_ms": c.latency_ms,
                                "timestamp": c.timestamp.isoformat(),
                            }
                            for c in au.calls
                        ],
                    }
                    for au in usage.agents
                ],
            },
        }
        write_json_file(output, output_data)
        console.print(f"Findings + usage written to {output}")

    if has_severe:
        raise typer.Exit(1)


async def _run_scan(
    request: EngagementRequest,
    agents: list[str] | None,
    tracker: ActivityTracker,
    scan_mode: "ScanMode",
    git_ref: str,
    retry_config: "RetryConfig",
    export_intel_path: str,
    use_db: bool = False,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    scoped_files: list[str] | None = None,
    validate: bool = True,
) -> "Engagement":
    from naviprobe.llm import create_llm_client
    from naviprobe.sast.orchestrator import run_sast_scan

    llm = create_llm_client()
    db_pool = await _maybe_connect_db(use_db)

    try:
        return await run_sast_scan(
            llm, request, agents, tracker,
            scan_mode=scan_mode, git_ref=git_ref,
            retry_config=retry_config, export_intel_path=export_intel_path,
            db_pool=db_pool, max_iterations=max_iterations,
            scoped_files=scoped_files, validate=validate,
        )
    finally:
        if db_pool:
            await db_pool.close()


def _display_findings(findings: list, verbose: bool) -> None:
    """Pretty-print findings to the terminal."""
    if not findings:
        return

    severity_order = {
        Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
        Severity.LOW: 3, Severity.INFO: 4,
    }
    findings = sorted(findings, key=lambda f: severity_order.get(f.severity, 5))

    console.print(f"\n{'━' * 70}")
    console.print("[bold]  FINDINGS[/bold]")
    console.print(f"{'━' * 70}")

    for f in findings:
        color = SEVERITY_COLORS.get(f.severity, "white")
        sev_badge = f"[{color}]{f.severity.value.upper():>8}[/{color}]"

        location = ""
        if f.file_path:
            location = f" — {f.file_path}"
            if f.line_number:
                location += f":{f.line_number}"

        console.print(f"\n  {sev_badge}  {f.title}{location}")
        if f.cwe_id:
            console.print(f"           [dim]{f.cwe_id}: {f.cwe_name}[/dim]")
        console.print(f"           [dim]Agent: {f.agent_name} | Confidence: {f.confidence:.0%}[/dim]")
        console.print()
        console.print(f"           {f.description}")

        if f.code_snippet:
            console.print("\n           [bold]Code:[/bold]")
            for line in f.code_snippet.splitlines():
                console.print(f"             {line}")

        if f.sink_info and f.sink_info.tainted_params:
            console.print(f"\n           [bold]Taint:[/bold] {' → '.join(f.sink_info.tainted_params)} → {f.sink_info.sink_type or 'sink'}")
            if f.sink_info.endpoint:
                console.print(f"           [bold]Endpoint:[/bold] {f.sink_info.endpoint}")
            if f.sink_info.suggested_payloads:
                console.print(f"           [bold]DAST payloads:[/bold] {', '.join(f.sink_info.suggested_payloads[:3])}")

        if verbose and f.reasoning:
            console.print("\n           [bold]Reasoning:[/bold]")
            for line in f.reasoning.splitlines():
                console.print(f"             [dim]{line}[/dim]")

        if f.remediation:
            console.print(f"\n           [bold]Fix:[/bold] {f.remediation}")

    console.print(f"\n{'━' * 70}\n")


# ─── DAST scan command ──────────────────────────────────────────────────────


@dast_app.command("scan")
def dast_scan(
    target: str = typer.Option(..., help="Target URL (e.g. http://localhost:3001)"),
    scope_file: str = typer.Option(..., "--scope", help="Path to scope.yaml"),
    sast_intel: str = typer.Option("", "--sast-intel", help="Path to SAST intel JSON"),
    agents: str = typer.Option("", help="Comma-separated agent names (default: all)"),
    output: str = typer.Option("", help="Write findings to JSON file"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show LLM reasoning"),
    budget: int = typer.Option(0, help="Token budget per phase (0 = auto-size from iterations + exploitation level)"),
    cost_budget: float = typer.Option(0.0, "--cost-budget", help="Cost budget in USD"),
    timeout: float = typer.Option(120.0, help="Per-LLM-call timeout in seconds"),
    max_retries: int = typer.Option(3, "--max-retries", help="Max retries per LLM call"),
    max_iterations: int = typer.Option(25, "--max-iterations", help="Max iterations per agent"),
    validate: bool = typer.Option(True, "--validate/--no-validate", help="Run the adversarial validator over findings (default on)"),
    skip_preflight: bool = typer.Option(False, "--skip-preflight", help="Skip preflight checks (LLM key, reachability, scope)"),
    bearer: str = typer.Option("", "--bearer", help="Bearer token attached to every request (auth)"),
    auth_header: list[str] = typer.Option(None, "--auth-header", help="Header 'Name: Value' on every request (repeatable)"),
    auth_cookie: list[str] = typer.Option(None, "--auth-cookie", help="Cookie 'name=value' on every request (repeatable)"),
    login_url: str = typer.Option("", "--login-url", help="Scripted login: POST credentials here before scanning"),
    login_body: str = typer.Option("", "--login-body", help="Scripted login: request body carrying credentials"),
    audit: str = typer.Option("", "--audit", help="Write audit log (JSON + Markdown report)"),
    db: bool = typer.Option(False, "--db", help="Persist findings to the local SQLite database"),
) -> None:
    """Run a DAST scan against a live target."""
    from naviprobe.dast.scope import load_scope_yaml
    from naviprobe.llm.resilient import RetryConfig
    from naviprobe.shared.logging_config import setup_logging

    # Load scope
    scope_path = Path(scope_file)
    if not scope_path.exists():
        console.print(f"[red]Error:[/red] scope file not found: {scope_file}")
        raise typer.Exit(1)
    scope = load_scope_yaml(str(scope_path))

    log_path = setup_logging()
    retry_config = RetryConfig(
        max_retries=max_retries, timeout_secs=timeout,
        token_budget=budget, cost_budget_usd=cost_budget,
    )

    console.print(Panel(
        f"[bold]NAVIPROBE DAST Scanner[/bold]\n"
        f"Target:  {target}\n"
        f"Scope:   {scope_file}\n"
        f"Hosts:   {', '.join(scope.approved_hosts)}\n"
        f"Level:   {scope.exploitation_level}\n"
        f"Intel:   {sast_intel or 'none (discovery mode)'}\n"
        f"Audit:   {audit or 'disabled'}\n"
        f"Log:     {log_path}",
        title="🛡️  NAVIPROBE DAST",
        border_style="red",
    ))

    tracker = _build_activity_listener(verbose)
    agent_list = [a.strip() for a in agents.split(",") if a.strip()] or None
    request = EngagementRequest(
        scan_type=ScanType.DAST, target_url=target, target_scope=scope,
    )

    from naviprobe.shared import preflight as pf
    from naviprobe.shared.config import settings
    _apply_cli_auth(scope, bearer, auth_header, auth_cookie, login_url, login_body)
    _preflight_gate(pf.run_dast_preflight(target, scope, settings), skip_preflight)

    try:
        engagement = asyncio.run(_run_dast_scan(
            request, scope, agent_list, tracker, retry_config,
            max_iterations, sast_intel, db, audit, validate,
        ))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled.[/yellow]")
        raise typer.Exit(130)

    _display_findings(engagement.findings, verbose)
    _display_dast_summary(engagement, log_path)

    if output:
        _write_findings_json(engagement, output, "dast")
        console.print(f"Findings written to {output}")

    if audit:
        console.print(f"[bold]Audit log:[/bold] {audit}.json (machine-readable)")
        console.print(f"[bold]Audit report:[/bold] {audit}.md (human-readable)")

    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in engagement.findings)
    if has_severe:
        raise typer.Exit(1)


async def _run_dast_scan(request, scope, agents, tracker, retry_config, max_iterations, sast_intel, use_db, audit_path="", validate=True):
    from naviprobe.dast.orchestrator import run_dast_scan
    from naviprobe.llm import create_llm_client

    llm = create_llm_client()
    db_pool = await _maybe_connect_db(use_db)
    try:
        return await run_dast_scan(
            llm, request, scope, agents=agents, tracker=tracker,
            retry_config=retry_config, max_iterations=max_iterations,
            sast_intel_path=sast_intel, db_pool=db_pool,
            audit_path=audit_path, validate=validate,
        )
    finally:
        if db_pool:
            await db_pool.close()


# ─── Full pipeline command ───────────────────────────────────────────────────


@app.command("scan")
def full_scan(
    repo: str = typer.Option(..., help="Path to repository (SAST)"),
    target: str = typer.Option(..., help="Target URL (DAST)"),
    scope_file: str = typer.Option(..., "--scope", help="Path to scope.yaml"),
    output: str = typer.Option("", help="Write findings to JSON file"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show LLM reasoning"),
    budget: int = typer.Option(0, help="Token budget per phase (0 = auto-size for DAST; unlimited for SAST)"),
    max_iterations: int = typer.Option(25, "--max-iterations", help="Max iterations per agent"),
    validate: bool = typer.Option(True, "--validate/--no-validate", help="Run the adversarial validators over SAST and DAST findings (default on)"),
    skip_preflight: bool = typer.Option(False, "--skip-preflight", help="Skip preflight checks (LLM key, repo, reachability, scope)"),
    bearer: str = typer.Option("", "--bearer", help="Bearer token attached to every DAST request (auth)"),
    auth_header: list[str] = typer.Option(None, "--auth-header", help="Header 'Name: Value' on every DAST request (repeatable)"),
    auth_cookie: list[str] = typer.Option(None, "--auth-cookie", help="Cookie 'name=value' on every DAST request (repeatable)"),
    login_url: str = typer.Option("", "--login-url", help="Scripted login: POST credentials here before the DAST phase"),
    login_body: str = typer.Option("", "--login-body", help="Scripted login: request body carrying credentials"),
    max_retries: int = typer.Option(3, "--max-retries", help="Max retries per LLM call"),
    timeout: float = typer.Option(120.0, help="Per-LLM-call timeout"),
    db: bool = typer.Option(False, "--db", help="Persist findings to the local SQLite database"),
) -> None:
    """Run full pipeline: SAST → intel export → DAST."""
    from naviprobe.dast.scope import load_scope_yaml
    from naviprobe.llm.resilient import RetryConfig
    from naviprobe.sast.mapper import ProjectMapper
    from naviprobe.shared.logging_config import setup_logging

    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        console.print(f"[red]Error:[/red] {repo} is not a directory")
        raise typer.Exit(1)

    scope_path = Path(scope_file)
    if not scope_path.exists():
        console.print(f"[red]Error:[/red] scope file not found: {scope_file}")
        raise typer.Exit(1)
    scope = load_scope_yaml(str(scope_path))

    log_path = setup_logging()
    retry_config = RetryConfig(
        max_retries=max_retries, timeout_secs=timeout,
        token_budget=budget,
    )

    console.print(Panel(
        f"[bold]NAVIPROBE Full Pipeline[/bold]\n"
        f"Phase 1: SAST → {repo_path}\n"
        f"Phase 2: DAST → {target}\n"
        f"Scope:   {scope_file}\n"
        f"Log:     {log_path}",
        title="🛡️  NAVIPROBE PIPELINE",
        border_style="magenta",
    ))

    # Interactive directory selection for SAST phase
    mapper = ProjectMapper(str(repo_path))
    project = mapper.analyze()
    console.print(f"\n[bold]Project Analysis[/bold] — {project.framework or 'Unknown'}")

    from rich.table import Table
    table = Table(show_header=True, header_style="bold", pad_edge=False, box=None)
    table.add_column("#", style="dim", width=3)
    table.add_column("Directory", min_width=25)
    table.add_column("Category", width=12)
    table.add_column("Files", justify="right", width=7)
    table.add_column("Scan?", width=6)

    sorted_dirs = sorted(project.directories.values(), key=lambda d: (not d.recommended, d.path))
    dir_index = {}
    idx = 0
    for info in sorted_dirs:
        if info.path == "." or info.depth > 1:
            continue
        idx += 1
        dir_index[idx] = info.path
        cat_colors = {"routes": "green bold", "source": "green", "config": "cyan",
                      "test": "yellow", "library": "red", "generated": "red",
                      "assets": "dim", "docs": "dim", "unknown": "white"}
        color = cat_colors.get(info.category.value, "white")
        marker = "[green]✓[/green]" if info.recommended else "[dim]–[/dim]"
        table.add_row(str(idx), f"{info.path}/", f"[{color}]{info.category.value}[/{color}]",
                      str(info.file_count), marker)
    console.print(table)
    console.print("\n[dim]Press Enter for recommended, 'all' for everything, or numbers like '1,3,5'[/dim]")

    try:
        choice = input("\n  → ").strip()
    except (EOFError, KeyboardInterrupt):
        choice = ""

    if choice.lower() == "all":
        selected_dirs = [i.path for i in sorted_dirs if i.path != "."]
    elif choice == "":
        selected_dirs = [i.path for i in sorted_dirs if i.recommended and i.path != "."]
    else:
        selected_dirs = []
        for p in choice.split(","):
            p = p.strip()
            if p.isdigit() and int(p) in dir_index:
                selected_dirs.append(dir_index[int(p)])

    scoped_files = mapper.get_files(selected_dirs) if selected_dirs else None
    console.print(f"  [cyan]{len(scoped_files or [])} files in SAST scope[/cyan]\n")

    tracker = _build_activity_listener(verbose)

    request = EngagementRequest(
        scan_type=ScanType.FULL_PIPELINE,
        project_id=str(repo_path.name),
        repo_path=str(repo_path),
        target_url=target,
        target_scope=scope,
    )

    from naviprobe.shared import preflight as pf
    from naviprobe.shared.config import settings
    _apply_cli_auth(scope, bearer, auth_header, auth_cookie, login_url, login_body)
    _preflight_gate(pf.run_pipeline_preflight(str(repo_path), target, scope, settings), skip_preflight)

    try:
        result = asyncio.run(_run_pipeline(
            request, scope, tracker, retry_config, max_iterations,
            scoped_files, db, validate,
        ))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled.[/yellow]")
        raise typer.Exit(130)

    # Display results
    if result.sast_engagement:
        console.print("\n[bold]SAST Results[/bold]")
        _display_findings(result.sast_engagement.findings, verbose)
    if result.dast_engagement:
        console.print("\n[bold]DAST Results[/bold]")
        _display_findings(result.dast_engagement.findings, verbose)

    # Summary
    console.print(Panel(
        f"[bold]Pipeline Complete[/bold]\n"
        f"SAST findings:         {len(result.sast_engagement.findings) if result.sast_engagement else 0}\n"
        f"DAST findings:         {len(result.dast_engagement.findings) if result.dast_engagement else 0}\n"
        f"Confirmed (SAST→DAST): {result.confirmed_findings}\n"
        f"Total:                 {result.total_findings}\n"
        f"Duration:              {result.duration_secs:.1f}s",
        title="Pipeline Summary",
        border_style="green" if result.confirmed_findings == 0 else "red",
    ))

    if output:
        _write_pipeline_json(result, output)

    if result.error:
        console.print(f"[red]Error: {result.error}[/red]")
        raise typer.Exit(1)


async def _run_pipeline(request, scope, tracker, retry_config, max_iterations, scoped_files, use_db, validate=True):
    from naviprobe.llm import create_llm_client
    from naviprobe.orchestration.orchestrator import run_scan

    llm = create_llm_client()
    db_pool = await _maybe_connect_db(use_db)
    try:
        return await run_scan(
            llm, request, scope=scope, tracker=tracker,
            retry_config=retry_config, max_iterations=max_iterations,
            scoped_files=scoped_files, db_pool=db_pool, validate=validate,
        )
    finally:
        if db_pool:
            await db_pool.close()


# ─── Shared helpers ──────────────────────────────────────────────────────────


async def _maybe_connect_db(use_db: bool):
    if not use_db:
        return None
    from naviprobe.db import DatabasePool
    from naviprobe.shared.config import settings
    pool = DatabasePool(
        dsn=settings.database_url, min_size=settings.db_pool_min,
        max_size=settings.db_pool_max, use_ssl=settings.db_use_ssl,
        ssl_ca_bundle=settings.db_ssl_ca_bundle,
    )
    await pool.initialize()
    return pool


def _display_dast_summary(engagement, log_path):
    usage = engagement.usage
    counts = {}
    for f in engagement.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    has_severe = counts.get("critical", 0) > 0 or counts.get("high", 0) > 0
    summary_parts = [f"{v} {k}" for k, v in sorted(counts.items())]

    lines = [
        f"[bold]{len(engagement.findings)} findings[/bold]",
        ", ".join(summary_parts) if summary_parts else "No vulnerabilities found ✓",
    ]
    if usage.total_llm_calls > 0:
        lines.append("\n[bold]Token Usage[/bold]")
        lines.append(f"  Total: {usage.total_tokens:,} tokens, ~${usage.estimated_cost_usd:.4f}")

    # Show what the agents actually did — the attack plan, which agents ran (and
    # why some were skipped), per-agent results, chains, validation, correlation.
    if engagement.agent_log:
        lines.append("\n[bold]What the agents did[/bold]")
        for entry in engagement.agent_log:
            lines.append(f"  {entry}")

    lines.append(f"\n[dim]Full log: {log_path}[/dim]")

    console.print(Panel("\n".join(lines), title="DAST Complete",
                        border_style="red" if has_severe else "green"))


def _write_findings_json(engagement, output, scan_type):
    data = {
        "engagement_id": engagement.id,
        "scan_type": scan_type,
        "status": engagement.status.value,
        "findings": [f.model_dump(mode="json") for f in engagement.findings],
        "usage": {
            "total_tokens": engagement.usage.total_tokens,
            "total_llm_calls": engagement.usage.total_llm_calls,
            "estimated_cost_usd": round(engagement.usage.estimated_cost_usd, 6),
        },
    }
    write_json_file(output, data)


def _write_pipeline_json(result, output):
    data = {
        "pipeline": True,
        "total_findings": result.total_findings,
        "confirmed_findings": result.confirmed_findings,
        "duration_secs": round(result.duration_secs, 2),
        "sast": {
            "findings": [f.model_dump(mode="json") for f in result.sast_engagement.findings]
        } if result.sast_engagement else None,
        "dast": {
            "findings": [f.model_dump(mode="json") for f in result.dast_engagement.findings]
        } if result.dast_engagement else None,
    }
    write_json_file(output, data)


if __name__ == "__main__":
    app()
