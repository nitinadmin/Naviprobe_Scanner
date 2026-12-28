"""NAVIPROBE API — FastAPI endpoints for scan management.

Routes:
  POST /api/scans/sast        — trigger SAST scan
  POST /api/scans/dast        — trigger DAST scan
  POST /api/scans/pipeline    — trigger full pipeline
  GET  /api/scans             — list scans
  GET  /api/scans/{id}        — get scan with findings
  GET  /api/scans/{id}/events — get live activity events for a scan
  GET  /api/findings          — list findings with filters
  GET  /api/findings/{id}     — get finding detail
  GET  /api/stats             — dashboard summary stats
  GET  /api/health            — health check
"""

from __future__ import annotations

import logging
import os
import secrets
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from naviprobe.shared.activity import Activity, ActivityTracker, ActivityType
from naviprobe.shared.cancellation import reset_cancel_check, set_cancel_check
from naviprobe.shared.config import settings
from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS
from naviprobe.shared.endpoints import normalize_endpoint as _normalize_endpoint
from naviprobe.shared.endpoints import same_vuln_class as _same_vuln_class

logger = logging.getLogger(__name__)


# ─── Path resolution ─────────────────────────────────────────────────────────
# The API can be started from any directory. We find the project root
# (where pyproject.toml lives) so relative paths like ./demo/vulnerable_app
# and demo/scope.yaml resolve correctly regardless of cwd.

def _find_project_root() -> str:
    """Walk up from the naviprobe package to find pyproject.toml."""
    pkg_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # naviprobe/
    for parent in [pkg_dir, os.path.dirname(pkg_dir)]:
        if os.path.isfile(os.path.join(parent, "pyproject.toml")):
            return parent
    return os.getcwd()

_PROJECT_ROOT = _find_project_root()


def _resolve_path(path: str, must_be: str = "dir") -> str:
    """Try to resolve a path: as-is first, then relative to project root.

    Returns the resolved absolute path, or the original if nothing matches.
    """
    check = os.path.isdir if must_be == "dir" else os.path.isfile
    # 1) Already valid (absolute or correct cwd)
    if check(path):
        return os.path.abspath(path)
    # 2) Relative to project root
    candidate = os.path.join(_PROJECT_ROOT, path)
    if check(candidate):
        return os.path.abspath(candidate)
    # 3) Strip a leading "./" and retry (note: not lstrip("./"), which would
    #    also eat the dots in "../x" and turn a traversal into a bare name).
    stripped = path[2:] if path.startswith("./") else path
    candidate2 = os.path.join(_PROJECT_ROOT, stripped)
    if check(candidate2):
        return os.path.abspath(candidate2)
    return path  # return original so the error message is clear


# ─── Filesystem confinement ─────────────────────────────────────────────────
# Every path that arrives over the API (repo to scan, scope file, intel file to
# read or write) is confined to an allow-list of roots. Without this, an API
# caller can point SAST at any directory the process can read, feed arbitrary
# files to the intel/scope loaders, and write intel JSON to any writable path.

def _allowed_roots() -> list[Path]:
    raw = (settings.naviprobe_allowed_roots or "").strip()
    if raw:
        entries = [p for p in raw.split(":") if p.strip()]
    else:
        entries = ["/repos", "/config", "/data", _PROJECT_ROOT, tempfile.gettempdir()]
    roots: list[Path] = []
    for e in entries:
        try:
            roots.append(Path(e).expanduser().resolve())
        except OSError:
            continue
    return roots


def _confine(path: str, *, label: str, for_write: bool = False) -> str:
    """Resolve `path` and require it to live under an allowed root.

    For writes the parent directory is checked (the file may not exist yet).
    Raises HTTP 400 on escape; the message never echoes the resolved path of
    the allowed roots to avoid leaking container layout.
    """
    if not path or "\x00" in path:
        raise HTTPException(status_code=400, detail=f"Invalid {label}.")
    try:
        target = Path(path).expanduser().resolve()
    except OSError:
        raise HTTPException(status_code=400, detail=f"Invalid {label}.")
    probe = target.parent if for_write else target
    for root in _allowed_roots():
        try:
            if probe.is_relative_to(root):
                return str(target)
        except (TypeError, ValueError):
            continue
    raise HTTPException(
        status_code=400,
        detail=f"{label} is outside the allowed directories "
               f"(set NAVIPROBE_ALLOWED_ROOTS to extend them).",
    )


app = FastAPI(
    title="NAVIPROBE Security Scanner",
    description="AI-powered adversarial security testing",
    version="0.1.0",
)

# ─── CORS ────────────────────────────────────────────────────────────────────
# The dashboard is served same-origin, so by default NO cross-origin access is
# granted. A wildcard here previously let any web page the developer visited
# drive the scanner (start DAST attacks, swap the LLM endpoint, read findings).
# Set NAVIPROBE_CORS_ORIGINS="https://a.example,https://b.example" to opt in.
_cors_origins = [o.strip() for o in settings.naviprobe_cors_origins.split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )

# ─── Authentication ──────────────────────────────────────────────────────────
# Every /api/* route (except the container healthcheck) requires a bearer token.
# The token comes from NAVIPROBE_API_TOKEN; if unset, one is generated per
# process and logged so a developer can paste it into the dashboard.

_PUBLIC_PATHS = frozenset({"/", "/api/health", "/docs", "/redoc", "/openapi.json"})


def _token_file() -> Path:
    """Path where the auto-generated per-install token is persisted.

    Defaults to a dotfile next to the SQLite database (both live on the /data
    volume), so each install — i.e. each data volume — gets its own token that
    survives restarts.
    """
    configured = (settings.naviprobe_token_file or "").strip()
    if configured:
        return Path(configured).expanduser()
    # Derive the data dir from the sqlite DATABASE_URL, else fall back to /data.
    data_dir = "/data"
    db_url = settings.database_url or ""
    if db_url.startswith("sqlite"):
        db_path = db_url.split("///")[-1]
        if db_path and db_path not in ("", ":memory:"):
            parent = os.path.dirname("/" + db_path.lstrip("/"))
            if parent:
                data_dir = parent
    return Path(data_dir) / ".api_token"


def _resolve_api_token() -> str:
    # 1) An explicit env token always wins (operator-managed / secrets manager).
    token = (settings.naviprobe_api_token or "").strip()
    if token:
        return token

    # 2) Reuse a token persisted on a previous run (stable per install).
    tf = _token_file()
    try:
        if tf.is_file():
            saved = tf.read_text(encoding="utf-8").strip()
            if saved:
                settings.naviprobe_api_token = saved
                logger.info(f"Loaded the persisted API token for this install from {tf}.")
                return saved
    except OSError:
        pass

    # 3) First run on this install: generate a unique token and persist it.
    token = secrets.token_urlsafe(32)
    settings.naviprobe_api_token = token
    persisted = False
    try:
        tf.parent.mkdir(parents=True, exist_ok=True)
        tf.write_text(token + "\n", encoding="utf-8")
        try:
            os.chmod(tf, 0o600)
        except OSError:
            pass
        persisted = True
    except OSError as e:
        logger.debug(f"Could not persist API token to {tf}: {e}")

    if persisted:
        logger.warning(
            "NAVIPROBE_API_TOKEN not set — generated a unique token for this install "
            f"and saved it to {tf} (stable across restarts). Read it any time with:\n"
            f"    docker compose exec naviprobe cat {tf}\n"
            "Paste it into the dashboard, or send it as 'Authorization: Bearer <token>'.\n"
            f"    API token: {token}"
        )
    else:
        logger.warning(
            "NAVIPROBE_API_TOKEN not set and the token file could not be written "
            f"({tf}) — generated a one-time token that CHANGES on restart. Set "
            "NAVIPROBE_API_TOKEN, or mount a writable /data volume, to make it stable.\n"
            f"    API token: {token}"
        )
    return token


_API_TOKEN = _resolve_api_token()


@app.middleware("http")
async def _require_api_token(request: Request, call_next):
    path = request.url.path
    if path in _PUBLIC_PATHS or path.startswith("/static/"):
        return await call_next(request)
    auth = request.headers.get("authorization", "")
    presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not presented:
        presented = request.headers.get("x-api-key", "").strip()
    if not presented or not secrets.compare_digest(presented, _API_TOKEN):
        return JSONResponse(
            status_code=401,
            content={"detail": "Missing or invalid API token."},
            headers={"WWW-Authenticate": "Bearer"},
        )
    return await call_next(request)

# ─── Store ───────────────────────────────────────────────────────────────
# In-memory is the fast path / fallback. When settings.db_enabled, scans and
# findings are ALSO persisted to the local SQLite database so they survive
# restarts and are tenant-partitioned by customer_id. Reads fall back to the
# DB on a miss.

_scans: dict[str, dict] = {}
_findings: dict[str, dict] = {}
_events: dict[str, list[dict]] = {}   # scan_id → list of activity events
_cancel_requested: set[str] = set()   # scan_ids asked to stop (cooperative cancellation)

# SQLite database pool. Initialized on startup when settings.db_enabled.
_db_pool: Any = None


@app.on_event("startup")
async def _init_db() -> None:
    global _db_pool
    if not getattr(settings, "db_enabled", False):
        logger.info("DB disabled (settings.db_enabled=False) — using in-memory store only")
        return
    try:
        from naviprobe.db.connection import DatabasePool
        _db_pool = DatabasePool(settings.database_url)
        await _db_pool.initialize(run_schema=True)   # creates the SQLite schema
        logger.info(f"SQLite database ready ({settings.database_url})")
    except Exception as e:
        logger.error(f"DB init failed ({e}); falling back to in-memory store")
        _db_pool = None


@app.on_event("shutdown")
async def _close_db() -> None:
    if _db_pool is not None:
        await _db_pool.close()

# Retention bound — prevent unbounded memory growth in long-running instances.
# When exceeded, the oldest completed scans (and their findings/events) are evicted.
MAX_RETAINED_SCANS = 200


def _enforce_retention() -> None:
    """Evict oldest completed scans when over the retention limit."""
    if len(_scans) <= MAX_RETAINED_SCANS:
        return
    # Sort by created_at, keep the newest MAX_RETAINED_SCANS
    ordered = sorted(_scans.values(), key=lambda s: s.get("created_at", ""))
    to_evict = ordered[: len(_scans) - MAX_RETAINED_SCANS]
    for scan in to_evict:
        # Only evict terminal scans, never running/queued ones
        if scan.get("status") in ("running", "queued"):
            continue
        sid = scan["id"]
        _scans.pop(sid, None)
        _events.pop(sid, None)
        for fid in [k for k, v in _findings.items() if v.get("scan_id") == sid]:
            _findings.pop(fid, None)


# ─── Request/Response models ─────────────────────────────────────────────────

class SASTScanRequest(BaseModel):
    repo_path: str
    agents: list[str] | None = None
    budget: int = 200000
    max_iterations: int = DEFAULT_MAX_ITERATIONS
    export_intel_path: str = ""  # optional: where to write SAST→DAST intel; blank = auto temp file
    customer_id: str = ""        # tenant partition key; blank = settings.default_customer_id

class DASTScanRequest(BaseModel):
    target_url: str
    scope_path: str
    sast_intel_path: str = ""
    agents: list[str] | None = None
    budget: int = 0             # 0 = auto-size per phase from iterations + exploitation level
    max_iterations: int = DEFAULT_MAX_ITERATIONS
    customer_id: str = ""        # tenant partition key; blank = settings.default_customer_id

class PipelineScanRequest(BaseModel):
    repo_path: str
    target_url: str
    scope_path: str
    budget: int = 200000
    max_iterations: int = DEFAULT_MAX_ITERATIONS

class ScanResponse(BaseModel):
    id: str
    scan_type: str
    status: str
    created_at: str
    message: str = ""


# ─── Live activity wiring ────────────────────────────────────────────────────

def _make_tracker(scan_id: str) -> ActivityTracker:
    """Create an ActivityTracker wired to the in-memory event store.

    Every activity event the agents emit gets immediately appended to
    _events[scan_id] and to _scans[scan_id]["agent_log"], so the
    dashboard can poll for live progress.
    """
    tracker = ActivityTracker()
    _events[scan_id] = []

    def _on_activity(activity: Activity) -> None:
        event = {
            "type": activity.type.value,
            "agent": activity.agent,
            "agent_run_id": activity.agent_run_id,
            "message": activity.message,
            "data": activity.data,
            "timestamp": activity.timestamp.isoformat(),
        }
        _events[scan_id].append(event)
        # Also append to the scan's agent_log for backward compat
        _scans[scan_id]["agent_log"].append(activity.message)
        # Update finding count live when findings are recorded
        if activity.type == ActivityType.FINDING_RECORDED:
            _scans[scan_id]["finding_count"] = _scans[scan_id].get("finding_count", 0) + 1

    tracker.on_activity(_on_activity)
    return tracker


# ─── Background scan runner ──────────────────────────────────────────────────

def _find_latest_sast_intel() -> str:
    """Find the intel path from the most recent completed SAST scan.

    Searches _scans for the latest completed SAST scan (local OR GitHub)
    that has an intel_path, so DAST scans auto-link without manual config.
    """
    sast_scans = [
        s for s in _scans.values()
        if s.get("scan_type") in ("sast", "github-sast")
        and s.get("status") == "completed"
        and s.get("intel_path")
        and os.path.isfile(s["intel_path"])
    ]
    if not sast_scans:
        return ""
    # Sort by created_at descending to get the most recent
    sast_scans.sort(key=lambda s: s.get("created_at", ""), reverse=True)
    return sast_scans[0]["intel_path"]

async def _enqueue_sast_scan(scan_id: str, req: SASTScanRequest) -> int:
    """Phase-2: create the parent engagement row, plan prioritized shards, and
    enqueue them for workers. Incremental when git_ref is available via the
    ledger (changed files only). Returns the number of jobs enqueued."""
    from naviprobe.db.repository import EngagementRepository
    from naviprobe.queue.jobs import JobQueue
    from naviprobe.queue.planner import plan_sast_shards

    customer_id = req.customer_id or settings.default_customer_id
    # Parent engagement row must exist first so shard findings satisfy the FK
    # and a worker can finalize it when the last shard completes.
    await EngagementRepository(_db_pool).create_pending(
        scan_id, customer_id, repo_path=req.repo_path)

    jobs = plan_sast_shards(
        req.repo_path, scan_id, customer_id=customer_id,
        total_budget=req.budget, shard_size=settings.shard_size,
    )
    await JobQueue(_db_pool).enqueue_many(jobs)
    logger.info(f"SAST scan {scan_id}: enqueued {len(jobs)} shard job(s) for customer {customer_id}")
    return len(jobs)


async def _run_sast_background(scan_id: str, req: SASTScanRequest):
    """Run SAST scan in background and update the store."""
    _scans[scan_id]["status"] = "running"
    tracker = _make_tracker(scan_id)
    _cancel_token = set_cancel_check(lambda: scan_id in _cancel_requested)
    try:
        from naviprobe.llm import create_llm_client
        from naviprobe.llm.resilient import RetryConfig
        from naviprobe.sast.export import export_sast_intel
        from naviprobe.sast.orchestrator import run_sast_scan
        from naviprobe.shared.contracts import EngagementRequest, ScanType

        llm = create_llm_client()
        request = EngagementRequest(
            scan_type=ScanType.SAST_FULL,
            repo_path=req.repo_path,
            customer_id=req.customer_id or settings.default_customer_id,
        )
        config = RetryConfig(token_budget=req.budget)

        # Decide where intel goes: the user-supplied path (from the UI/API), or
        # an auto temp file so subsequent DAST scans can still auto-arm. Passing
        # export_intel_path into the orchestrator means the write is robust
        # (expands ~, creates parent dirs) and happens even with zero findings.
        import tempfile
        user_path = (req.export_intel_path or "").strip()
        if user_path:
            intel_target = user_path
        else:
            _intel_dir = tempfile.mkdtemp(prefix=f"naviprobe_intel_{scan_id}_")
            intel_target = os.path.join(_intel_dir, "intel.json")

        engagement = await run_sast_scan(
            llm, request, req.agents,
            tracker=tracker,
            retry_config=config, max_iterations=req.max_iterations,
            export_intel_path=intel_target,
            db_pool=_db_pool,   # persists engagement + findings + ledger when configured
        )

        _store_engagement(scan_id, "sast", engagement)

        # Record the resolved intel path (if the orchestrator wrote it) so DAST
        # auto-discovery and the dashboard banner can pick it up.
        from pathlib import Path as _Path
        resolved = _Path(intel_target).expanduser()
        if resolved.is_file():
            intel_pkg = export_sast_intel(
                engagement.findings,
                engagement_id=engagement.id,
                repo_path=req.repo_path,
            )
            _scans[scan_id]["intel_path"] = str(resolved)
            _scans[scan_id]["intel_summary"] = (
                f"{intel_pkg.total_endpoints} endpoints, "
                f"{intel_pkg.total_tainted_params} tainted params"
            )
            logger.info(f"SAST scan {scan_id}: intel written to {resolved}")

    except Exception as e:
        logger.error(f"SAST scan {scan_id} failed: {e}", exc_info=True)
        _scans[scan_id]["status"] = "failed"
        _scans[scan_id]["error"] = str(e)
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
    finally:
        _finalize_cancellation(scan_id, _cancel_token)


async def _run_dast_background(scan_id: str, req: DASTScanRequest):
    """Run DAST scan in background."""
    _scans[scan_id]["status"] = "running"
    tracker = _make_tracker(scan_id)
    _cancel_token = set_cancel_check(lambda: scan_id in _cancel_requested)
    try:
        from naviprobe.dast.orchestrator import run_dast_scan
        from naviprobe.dast.scope import load_scope_yaml
        from naviprobe.llm import create_llm_client
        from naviprobe.llm.resilient import RetryConfig
        from naviprobe.shared.contracts import EngagementRequest, ScanType

        llm = create_llm_client()
        scope = load_scope_yaml(req.scope_path)
        request = EngagementRequest(
            scan_type=ScanType.DAST, target_url=req.target_url, target_scope=scope,
            customer_id=req.customer_id or settings.default_customer_id,
        )
        config = RetryConfig(token_budget=req.budget)

        # Auto-discover SAST intel if not explicitly provided
        intel_path = req.sast_intel_path
        if not intel_path:
            intel_path = _find_latest_sast_intel()
            if intel_path:
                logger.info(f"DAST scan {scan_id}: auto-discovered SAST intel at {intel_path}")
                _scans[scan_id]["agent_log"].append("Auto-loaded SAST intel from previous scan")

        engagement = await run_dast_scan(
            llm, request, scope,
            agents=req.agents, tracker=tracker,
            retry_config=config,
            max_iterations=req.max_iterations,
            sast_intel_path=intel_path,
            db_pool=_db_pool,
        )

        _store_engagement(scan_id, "dast", engagement)
    except Exception as e:
        logger.error(f"DAST scan {scan_id} failed: {e}", exc_info=True)
        _scans[scan_id]["status"] = "failed"
        _scans[scan_id]["error"] = str(e)
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
    finally:
        _finalize_cancellation(scan_id, _cancel_token)


async def _run_pipeline_background(scan_id: str, req: PipelineScanRequest):
    """Run full pipeline in background."""
    _scans[scan_id]["status"] = "running"
    tracker = _make_tracker(scan_id)
    _cancel_token = set_cancel_check(lambda: scan_id in _cancel_requested)
    try:
        from naviprobe.dast.scope import load_scope_yaml
        from naviprobe.llm import create_llm_client
        from naviprobe.llm.resilient import RetryConfig
        from naviprobe.orchestration.orchestrator import run_scan
        from naviprobe.shared.contracts import EngagementRequest, ScanType

        llm = create_llm_client()
        scope = load_scope_yaml(req.scope_path)
        request = EngagementRequest(
            scan_type=ScanType.FULL_PIPELINE,
            repo_path=req.repo_path, target_url=req.target_url, target_scope=scope,
        )
        config = RetryConfig(token_budget=req.budget)

        result = await run_scan(
            llm, request, scope=scope, tracker=tracker,
            retry_config=config, max_iterations=req.max_iterations,
        )

        if hasattr(result, "sast_engagement") and result.sast_engagement:
            _store_engagement(scan_id, "pipeline", result.sast_engagement)
        if hasattr(result, "dast_engagement") and result.dast_engagement:
            for f in result.dast_engagement.findings:
                _store_finding(scan_id, f)
            _scans[scan_id]["finding_count"] = _scans[scan_id].get("finding_count", 0) + len(result.dast_engagement.findings)

        _scans[scan_id]["status"] = "completed"
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
        _scans[scan_id]["confirmed_findings"] = getattr(result, "confirmed_findings", 0)

    except Exception as e:
        logger.error(f"Pipeline scan {scan_id} failed: {e}", exc_info=True)
        _scans[scan_id]["status"] = "failed"
        _scans[scan_id]["error"] = str(e)
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
    finally:
        _finalize_cancellation(scan_id, _cancel_token)


def _finalize_cancellation(scan_id: str, token) -> None:
    """Reset the cancel check and, if a stop was requested, mark the scan cancelled.

    Runs in the background task's finally block, so it overrides whatever final
    status the run set (completed/failed) with "cancelled". Partial findings
    already persisted during the run are kept.
    """
    reset_cancel_check(token)
    if scan_id in _cancel_requested:
        _scans[scan_id]["status"] = "cancelled"
        if not _scans[scan_id].get("completed_at"):
            _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
        if not _scans[scan_id].get("error"):
            _scans[scan_id]["error"] = "Scan cancelled by user"
        _cancel_requested.discard(scan_id)


def _store_engagement(scan_id: str, scan_type: str, engagement):
    """Store engagement results in memory."""
    _scans[scan_id]["status"] = engagement.status.value
    _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
    _scans[scan_id]["finding_count"] = len(engagement.findings)
    _scans[scan_id]["agent_log"] = engagement.agent_log
    _scans[scan_id]["usage"] = {
        "total_tokens": engagement.usage.total_tokens,
        "total_llm_calls": engagement.usage.total_llm_calls,
        "estimated_cost_usd": round(engagement.usage.estimated_cost_usd, 6),
    }

    for f in engagement.findings:
        _store_finding(scan_id, f)

    _enforce_retention()


def _store_finding(scan_id: str, finding) -> None:
    """Store a finding in memory."""
    f_id = finding.id
    _findings[f_id] = {
        "id": f_id,
        "scan_id": scan_id,
        "source": finding.source.value,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "cwe_id": finding.cwe_id,
        "cwe_name": finding.cwe_name,
        "endpoint": finding.endpoint,
        "method": finding.method,
        "evidence": finding.evidence,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "code_snippet": finding.code_snippet,
        "curl_command": finding.curl_command,
        "reproduction_steps": finding.reproduction_steps,
        "remediation": finding.remediation,
        "reasoning": finding.reasoning,
        "agent_name": finding.agent_name,
        "agent_run_id": finding.agent_run_id,
        "correlation_status": str(finding.correlation_status.value) if hasattr(finding.correlation_status, "value") else str(finding.correlation_status),
        "correlated_finding_id": finding.correlated_finding_id,
        "validation_status": finding.validation.status.value if finding.validation else "unvalidated",
        "validation_rationale": finding.validation.rationale if finding.validation else "",
    }


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    return {
        "status": "ok", "version": "0.1.0",
        "llm_configured": _llm_key_present(),
    }


# ─── Runtime LLM configuration ───────────────────────────────────────────────
# So a developer can just start the container and paste in their API key — no
# rebuild, no restart. The key is held in process memory only (never persisted
# to the SQLite file) and takes effect on the next scan, because the LLM client
# is created fresh per scan from these settings.

class LLMConfigRequest(BaseModel):
    provider: str = ""     # "anthropic" | "openai" | "ollama" (blank = keep current)
    model: str = ""        # blank = keep current
    api_key: str = ""      # the provider key (blank = keep current)
    ollama_base_url: str = ""


def _llm_key_present() -> bool:
    """True when the currently-selected provider has what it needs to run."""
    from naviprobe.shared.config import LLMProvider
    if settings.llm_provider == LLMProvider.ANTHROPIC:
        return bool(settings.anthropic_api_key)
    if settings.llm_provider == LLMProvider.OPENAI:
        return bool(settings.openai_api_key)
    if settings.llm_provider == LLMProvider.OLLAMA:
        return True   # local, no key required
    return False


@app.get("/api/config/llm")
async def get_llm_config():
    """Report the active LLM provider/model and whether a key is configured.

    The API key itself is never returned.
    """
    return {
        "provider": settings.llm_provider.value,
        "model": settings.llm_model,
        "key_configured": _llm_key_present(),
        "providers": ["anthropic", "openai", "ollama"],
    }


@app.post("/api/config/llm")
async def set_llm_config(req: LLMConfigRequest):
    """Set the LLM provider/model/key at runtime (in-memory only)."""
    from naviprobe.shared.config import LLMProvider

    if req.provider:
        try:
            settings.llm_provider = LLMProvider(req.provider.lower())
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown provider '{req.provider}'. Use anthropic, openai, or ollama.",
            )
    if req.model:
        settings.llm_model = req.model
    if req.ollama_base_url:
        from urllib.parse import urlparse as _urlparse
        _u = _urlparse(req.ollama_base_url)
        if _u.scheme not in ("http", "https") or not _u.hostname:
            raise HTTPException(status_code=400, detail="ollama_base_url must be an http(s) URL.")
        settings.ollama_base_url = req.ollama_base_url
    if req.api_key:
        if settings.llm_provider == LLMProvider.ANTHROPIC:
            settings.anthropic_api_key = req.api_key
        elif settings.llm_provider == LLMProvider.OPENAI:
            settings.openai_api_key = req.api_key

    logger.info(
        f"LLM config updated at runtime: provider={settings.llm_provider.value}, "
        f"model={settings.llm_model}, key_configured={_llm_key_present()}"
    )
    return {
        "status": "ok",
        "provider": settings.llm_provider.value,
        "model": settings.llm_model,
        "key_configured": _llm_key_present(),
    }


# ─── Scope-file builder ──────────────────────────────────────────────────────
# Lets the dashboard generate a DAST scope YAML from a form instead of making
# the developer hand-write one. Files are written to a confined, writable
# directory (never an arbitrary path), and the returned path is what a DAST or
# pipeline scan then references.

_SCOPES_DIR_CACHE: str | None = None


def _scopes_dir() -> str:
    """Return a writable directory for generated scope files (confined)."""
    global _SCOPES_DIR_CACHE
    if _SCOPES_DIR_CACHE:
        return _SCOPES_DIR_CACHE
    import tempfile
    candidates = [
        "/data/scopes",                                   # container volume
        os.path.join(_PROJECT_ROOT, "scopes", "generated"),
        os.path.join(tempfile.gettempdir(), "naviprobe_scopes"),
    ]
    for d in candidates:
        try:
            os.makedirs(d, exist_ok=True)
            probe = os.path.join(d, ".write_test")
            with open(probe, "w") as fh:
                fh.write("")
            os.remove(probe)
            _SCOPES_DIR_CACHE = d
            return d
        except Exception:
            continue
    # Last resort — should never hit this
    _SCOPES_DIR_CACHE = tempfile.mkdtemp(prefix="naviprobe_scopes_")
    return _SCOPES_DIR_CACHE


class ScopeCreateRequest(BaseModel):
    approved_hosts: list[str] = []
    approved_ports: list[int] = []
    approved_protocols: list[str] = ["http", "https"]
    excluded_paths: list[str] = []
    max_request_rate: int = 30
    allow_destructive_writes: bool = False
    time_budget_seconds: int = 1800
    exploitation_level: int = 2
    name: str = ""            # optional filename hint


@app.post("/api/scope")
async def create_scope(req: ScopeCreateRequest):
    """Write a validated DAST scope YAML and return its path.

    The scope is validated with the same TargetScope model the scan loader
    uses, so an invalid combination is rejected here with a clear 400.
    """
    import re as _re

    import yaml

    from naviprobe.shared.contracts import TargetScope

    hosts = [h.strip() for h in req.approved_hosts if h and h.strip()]
    if not hosts:
        raise HTTPException(status_code=400, detail="At least one approved host is required.")

    # In a container, a loopback target gets rewritten to host.docker.internal
    # at request time (see naviprobe.shared.container). Approve that alias too,
    # so a scope the user built for "localhost" also covers the rewritten host
    # and a scan aimed straight at host.docker.internal is never blocked.
    from naviprobe.shared.container import DOCKER_HOST_ALIAS, LOOPBACK_HOSTS, in_container
    if in_container() and not settings.public_only_mode and any(h.lower() in LOOPBACK_HOSTS for h in hosts):
        if DOCKER_HOST_ALIAS not in hosts:
            hosts.append(DOCKER_HOST_ALIAS)

    try:
        scope = TargetScope(
            approved_hosts=hosts,
            approved_ports=[int(p) for p in req.approved_ports],
            approved_protocols=req.approved_protocols or ["http", "https"],
            excluded_paths=[p.strip() for p in req.excluded_paths if p and p.strip()],
            max_request_rate=int(req.max_request_rate),
            allow_destructive_writes=bool(req.allow_destructive_writes),
            time_budget_seconds=int(req.time_budget_seconds),
            exploitation_level=int(req.exploitation_level),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid scope: {e}")

    # Confine the filename — strip anything that could traverse directories.
    safe = _re.sub(r"[^A-Za-z0-9._-]", "-", (req.name or "").strip())
    safe = safe.strip("-.") or f"scope-{uuid.uuid4().hex[:8]}"
    if not safe.lower().endswith((".yaml", ".yml")):
        safe += ".yaml"

    data = {
        "approved_hosts": scope.approved_hosts,
        "approved_ports": scope.approved_ports,
        "approved_protocols": scope.approved_protocols,
        "excluded_paths": scope.excluded_paths,
        "exploitation_level": scope.exploitation_level,
        "max_request_rate": scope.max_request_rate,
        "time_budget_seconds": scope.time_budget_seconds,
        "allow_destructive_writes": scope.allow_destructive_writes,
    }
    path = os.path.join(_scopes_dir(), safe)
    with open(path, "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False, default_flow_style=False)
    logger.info(f"Scope file written: {path}")
    return {"path": path, "name": safe, "scope": data}


@app.get("/api/intel")
async def available_intel():
    """List available SAST intel packages that can arm DAST scans.

    Returns completed SAST/GitHub scans that have exported intel,
    so the dashboard can show the user what will auto-load.
    """
    intel_scans = [
        {
            "scan_id": s["id"],
            "scan_type": s["scan_type"],
            "repo": s.get("repo_path", ""),
            "branch": s.get("branch_scanned", s.get("target_branch", "")),
            "finding_count": s.get("finding_count", 0),
            "intel_path": s.get("intel_path", ""),
            "intel_summary": s.get("intel_summary", ""),
            "created_at": s.get("created_at", ""),
        }
        for s in _scans.values()
        if s.get("scan_type") in ("sast", "github-sast")
        and s.get("status") == "completed"
        and s.get("intel_path")
        and os.path.isfile(s.get("intel_path", ""))
    ]
    intel_scans.sort(key=lambda s: s.get("created_at", ""), reverse=True)
    latest = intel_scans[0] if intel_scans else None
    return {
        "available": intel_scans,
        "latest": latest,
        "auto_arm": latest is not None,
    }


@app.get("/api/attack-plan")
async def attack_plan(exploitation_level: int = Query(2)):
    """Preview the intelligence engine's attack plan for the latest SAST intel.

    Shows which DAST agents will run, the ordered attack steps, and
    detected chain opportunities — before running the DAST scan.
    """
    intel_path = _find_latest_sast_intel()
    if not intel_path:
        return {"has_plan": False, "reason": "No SAST intel available. Run a SAST scan first."}

    try:
        from naviprobe.dast.intel_loader import IntelLoader
        from naviprobe.dast.intelligence import IntelligenceEngine

        loader = IntelLoader(intel_path=intel_path)
        engine = IntelligenceEngine(loader.intel if loader.has_intel else None)
        plan = engine.plan(exploitation_level=exploitation_level)

        return {
            "has_plan": True,
            "summary": plan.summary,
            "skip_recon": plan.skip_recon,
            "total_exploitability": plan.total_exploitability,
            "available_yields": plan.available_yields,
            "agents": [
                {
                    "agent": a.agent,
                    "should_run": a.should_run,
                    "reason": a.reason,
                    "priority": a.priority,
                    "budget_share": a.budget_share,
                }
                for a in plan.agents
            ],
            "steps": [
                {
                    "order": s.order,
                    "endpoint": s.endpoint,
                    "attack_class": s.attack_class,
                    "exploitability": s.exploitability,
                    "yields": s.yields,
                    "rationale": s.rationale,
                }
                for s in plan.steps
            ],
            "chains": [
                {
                    "name": c.name,
                    "steps": c.steps,
                    "yield_flow": c.yield_flow,
                    "impact": c.impact,
                    "confidence": c.confidence,
                    "priority": c.priority,
                }
                for c in plan.chains
            ],
        }
    except Exception as e:
        logger.error(f"Attack plan generation failed: {e}", exc_info=True)
        return {"has_plan": False, "reason": str(e)}


@app.post("/api/scans/sast", response_model=ScanResponse)
async def create_sast_scan(req: SASTScanRequest, bg: BackgroundTasks):
    req.repo_path = _confine(_resolve_path(req.repo_path, "dir"), label="repo_path")
    if req.export_intel_path.strip():
        req.export_intel_path = _confine(req.export_intel_path.strip(),
                                         label="export_intel_path", for_write=True)
    if not os.path.isdir(req.repo_path):
        raise HTTPException(status_code=400, detail=f"Repository path not found: {req.repo_path}. Ensure the path exists or run the API from the project root.")

    scan_id = str(uuid.uuid4())[:8]
    logger.info(f"API: SAST scan {scan_id} requested for {req.repo_path}")
    _scans[scan_id] = {
        "id": scan_id, "scan_type": "sast", "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repo_path": req.repo_path, "finding_count": 0,
        "agent_log": [], "usage": {}, "error": "", "completed_at": "",
    }

    # Phase-2 path: decompose into shard jobs and let workers execute them.
    # Falls back to inline BackgroundTasks when the queue/DB isn't configured.
    if settings.queue_enabled and _db_pool is not None:
        n = await _enqueue_sast_scan(scan_id, req)
        _scans[scan_id]["agent_log"].append(f"Enqueued {n} shard job(s) for workers")
        return ScanResponse(id=scan_id, scan_type="sast", status="queued",
                            created_at=_scans[scan_id]["created_at"],
                            message=f"SAST scan sharded into {n} job(s) on {req.repo_path}")

    bg.add_task(_run_sast_background, scan_id, req)
    return ScanResponse(id=scan_id, scan_type="sast", status="queued",
                       created_at=_scans[scan_id]["created_at"],
                       message=f"SAST scan started on {req.repo_path}")


@app.post("/api/scans/dast", response_model=ScanResponse)
async def create_dast_scan(req: DASTScanRequest, bg: BackgroundTasks):
    if req.scope_path:
        req.scope_path = _confine(_resolve_path(req.scope_path, "file"), label="scope_path")
        if not os.path.isfile(req.scope_path):
            raise HTTPException(status_code=400, detail=f"Scope file not found: {req.scope_path}. Ensure the path exists or run the API from the project root.")
    if req.sast_intel_path:
        req.sast_intel_path = _confine(_resolve_path(req.sast_intel_path, "file"),
                                       label="sast_intel_path")

    scan_id = str(uuid.uuid4())[:8]
    logger.info(f"API: DAST scan {scan_id} requested for {req.target_url}")
    _scans[scan_id] = {
        "id": scan_id, "scan_type": "dast", "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target_url": req.target_url, "finding_count": 0,
        "agent_log": [], "usage": {}, "error": "", "completed_at": "",
    }
    # NOTE: DAST always runs inline. Sharded/queued execution is SAST-only for
    # now; the DAST batch worker (endpoint batching across runs) is the remaining
    # Phase-2 slice. DAST still persists to Postgres + ledger via its orchestrator.
    bg.add_task(_run_dast_background, scan_id, req)
    return ScanResponse(id=scan_id, scan_type="dast", status="queued",
                       created_at=_scans[scan_id]["created_at"],
                       message=f"DAST scan started on {req.target_url}")


@app.post("/api/scans/pipeline", response_model=ScanResponse)
async def create_pipeline_scan(req: PipelineScanRequest, bg: BackgroundTasks):
    req.repo_path = _confine(_resolve_path(req.repo_path, "dir"), label="repo_path")
    if not os.path.isdir(req.repo_path):
        raise HTTPException(status_code=400, detail=f"Repository path not found: {req.repo_path}. Ensure the path exists or run the API from the project root.")
    if req.scope_path:
        req.scope_path = _confine(_resolve_path(req.scope_path, "file"), label="scope_path")
        if not os.path.isfile(req.scope_path):
            raise HTTPException(status_code=400, detail=f"Scope file not found: {req.scope_path}. Ensure the path exists or run the API from the project root.")

    scan_id = str(uuid.uuid4())[:8]
    logger.info(f"API: Pipeline scan {scan_id} requested: {req.repo_path} -> {req.target_url}")
    _scans[scan_id] = {
        "id": scan_id, "scan_type": "pipeline", "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repo_path": req.repo_path, "target_url": req.target_url,
        "finding_count": 0, "agent_log": [], "usage": {}, "error": "", "completed_at": "",
    }
    bg.add_task(_run_pipeline_background, scan_id, req)
    return ScanResponse(id=scan_id, scan_type="pipeline", status="queued",
                       created_at=_scans[scan_id]["created_at"],
                       message=f"Pipeline scan: {req.repo_path} -> {req.target_url}")


async def _scan_from_db(scan_id: str, customer_id: str | None = None) -> dict | None:
    """Read a scan's authoritative state from Postgres (tenant-scoped).

    Returns a dict shaped like the in-memory scan record, or None if the DB is
    off or the engagement isn't there yet. This is what makes worker-driven
    (sharded) scans render correctly and makes any scan survive an API restart.
    """
    if _db_pool is None:
        return None
    from naviprobe.db.repository import EngagementRepository, FindingsRepository
    cid = customer_id or settings.default_customer_id
    eng = await EngagementRepository(_db_pool).get(scan_id, customer_id=cid)
    if eng is None:
        return None
    findings = await FindingsRepository(_db_pool).list_by_engagement(scan_id, customer_id=cid)
    return {
        "id": eng["id"],
        "scan_type": "sast" if str(eng.get("scan_type", "")).startswith("sast") else "dast",
        "status": eng["status"],
        "created_at": eng["created_at"].isoformat() if eng.get("created_at") else "",
        "completed_at": eng["completed_at"].isoformat() if eng.get("completed_at") else "",
        "repo_path": eng.get("repo_path", ""),
        "finding_count": eng.get("finding_count", 0),
        "error": eng.get("error", ""),
        "agent_log": eng.get("agent_log", []),
        "findings": findings,
    }


@app.get("/api/scans")
async def list_scans():
    # Merge DB-backed scans (authoritative, durable) with any in-memory-only ones
    # (e.g. a scan currently running inline before its row is written).
    merged: dict[str, dict] = {}
    if _db_pool is not None:
        try:
            from naviprobe.db.repository import EngagementRepository
            rows = await EngagementRepository(_db_pool).list_recent(
                customer_id=settings.default_customer_id, limit=100)
            for r in rows:
                merged[r["id"]] = {
                    "id": r["id"],
                    "scan_type": "sast" if str(r.get("scan_type", "")).startswith("sast") else "dast",
                    "status": r["status"],
                    "created_at": r["created_at"].isoformat() if r.get("created_at") else "",
                    "finding_count": r.get("finding_count", 0),
                }
        except Exception as e:
            logger.warning(f"list_scans DB read failed, using memory only: {e}")
    for sid, s in _scans.items():
        merged.setdefault(sid, s)   # DB wins on conflict; in-memory fills gaps
    scans = sorted(merged.values(), key=lambda s: s.get("created_at", ""), reverse=True)
    return {"scans": scans, "total": len(scans)}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    # Postgres is authoritative when configured (covers sharded/worker scans and
    # survives restarts); fall back to the in-memory record for live inline runs.
    db_scan = await _scan_from_db(scan_id)
    if db_scan is not None and db_scan["status"] in ("completed", "failed"):
        return db_scan
    if scan_id not in _scans:
        if db_scan is not None:
            return db_scan   # running sharded scan, not in this process's memory
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    scan = _scans[scan_id]
    scan_findings = [f for f in _findings.values() if f["scan_id"] == scan_id]
    if not scan_findings and db_scan is not None:
        scan_findings = db_scan["findings"]   # findings live in DB for sharded scans
        scan = {**scan, "status": db_scan["status"], "finding_count": db_scan["finding_count"]}
    return {**scan, "findings": scan_findings}


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    """Request a running scan to stop.

    Cooperative: the scan halts after its current agent step (no partial LLM
    call is wasted, and findings already recorded are kept). A sharded/worker
    scan not tracked in this process can't be cancelled here.
    """
    scan = _scans.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found (or not cancelable from this process).")
    if scan["status"] in ("completed", "failed", "cancelled"):
        return {"id": scan_id, "status": scan["status"], "message": "Scan already finished."}

    _cancel_requested.add(scan_id)
    scan["status"] = "cancelling"
    logger.info(f"Cancellation requested for scan {scan_id}")
    return {
        "id": scan_id,
        "status": "cancelling",
        "message": "Stop requested. The scan will halt after the current step.",
    }


@app.get("/api/scans/{scan_id}/events")
async def get_scan_events(scan_id: str, since: int = Query(0)):
    """Get live activity events for a scan.

    Use ?since=N to get only events after index N (for polling).
    Returns events and the current cursor position.
    """
    if scan_id not in _scans:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    events = _events.get(scan_id, [])
    return {
        "events": events[since:],
        "cursor": len(events),
        "scan_status": _scans[scan_id]["status"],
    }


@app.get("/api/findings")
async def list_findings(
    severity: str | None = Query(None),
    source: str | None = Query(None),
    scan_id: str | None = Query(None),
    correlation: str | None = Query(None),
):
    results = list(_findings.values())
    if severity:
        results = [f for f in results if f["severity"] == severity]
    if source:
        results = [f for f in results if f["source"] == source]
    if scan_id:
        results = [f for f in results if f["scan_id"] == scan_id]
    if correlation:
        results = [f for f in results if f["correlation_status"] == correlation]

    results.sort(key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f["severity"], 5))
    return {"findings": results, "total": len(results)}


@app.get("/api/findings/{finding_id}")
async def get_finding(finding_id: str):
    if finding_id not in _findings:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    return _findings[finding_id]


@app.get("/api/stats")
async def get_stats():
    """Dashboard summary stats."""
    all_findings = list(_findings.values())
    by_severity = {}
    by_source = {}
    by_validation = {}
    confirmed = 0
    for f in all_findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_source[f["source"]] = by_source.get(f["source"], 0) + 1
        vs = f.get("validation_status", "unvalidated")
        by_validation[vs] = by_validation.get(vs, 0) + 1
        if f.get("correlation_status") == "confirmed":
            confirmed += 1

    return {
        "total_scans": len(_scans),
        "total_findings": len(all_findings),
        "confirmed_findings": confirmed,
        "by_severity": by_severity,
        "by_source": by_source,
        "by_validation": by_validation,
        "running_scans": sum(1 for s in _scans.values() if s["status"] == "running"),
    }


@app.get("/api/correlations")
async def get_correlations():
    """SAST↔DAST correlation view.

    Pairs SAST findings with DAST findings that confirmed them.
    Also lists unconfirmed SAST findings (code-only, no runtime proof)
    and independent DAST findings (runtime-only, no code trace).
    """
    all_findings = list(_findings.values())
    sast = [f for f in all_findings if f["source"] == "sast"]
    dast = [f for f in all_findings if f["source"] == "dast"]

    # Build lookup: sast_finding_id → DAST finding
    dast_by_sast_id = {}
    for d in dast:
        sid = d.get("correlated_finding_id")
        if sid:
            dast_by_sast_id[sid] = d

    pairs = []
    matched_sast_ids = set()
    matched_dast_ids = set()

    # Pair SAST → DAST by correlated_finding_id
    for s in sast:
        d = dast_by_sast_id.get(s["id"])
        if d:
            pairs.append({
                "sast": s,
                "dast": d,
                "status": "confirmed",
                "severity": min(
                    s["severity"], d["severity"],
                    key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x, 5)
                ),
            })
            matched_sast_ids.add(s["id"])
            matched_dast_ids.add(d["id"])

    # Also try matching by endpoint + vuln class for non-ID correlations.
    # Endpoint alone is NOT enough — a DAST-only finding at an endpoint that also
    # has an unrelated SAST finding must stay DAST-only, so require the same class.
    for s in sast:
        if s["id"] in matched_sast_ids or not s.get("endpoint"):
            continue
        s_ep = _normalize_endpoint(s["endpoint"])
        if not s_ep:
            continue
        for d in dast:
            if d["id"] in matched_dast_ids or not d.get("endpoint"):
                continue
            if s_ep != _normalize_endpoint(d.get("endpoint") or d.get("request_url", "")):
                continue
            if not _same_vuln_class(s.get("cwe_id", ""), s.get("title", ""),
                                    d.get("cwe_id", ""), d.get("title", "")):
                continue
            pairs.append({
                "sast": s,
                "dast": d,
                "status": "likely",
                "severity": s["severity"],
            })
            matched_sast_ids.add(s["id"])
            matched_dast_ids.add(d["id"])
            break

    unconfirmed_sast = [s for s in sast if s["id"] not in matched_sast_ids and s["severity"] != "info"]
    independent_dast = [d for d in dast if d["id"] not in matched_dast_ids and d["severity"] != "info"]

    return {
        "pairs": pairs,
        "unconfirmed_sast": unconfirmed_sast,
        "independent_dast": independent_dast,
        "total_pairs": len(pairs),
        "total_unconfirmed": len(unconfirmed_sast),
        "total_independent": len(independent_dast),
    }


# ─── GitHub Integration ─────────────────────────────────────────────────────

_github_client: Any = None  # Cached GitHubClient instance


class GitHubConnectRequest(BaseModel):
    auth_mode: str = "pat"              # "pat" or "app"
    token: str = ""                     # PAT token
    app_id: int = 0                     # GitHub App ID
    private_key: str = ""               # GitHub App private key (PEM)
    installation_id: int = 0            # GitHub App installation ID


class GitHubScanRequest(BaseModel):
    repo_full_name: str                 # owner/repo
    branch: str = ""                    # empty = default branch
    preset_exclusions: list[str] = ["libraries", "build", "media"]
    custom_exclusions: list[str] = []
    use_naviprobeignore: bool = True
    budget: int = 200000
    max_iterations: int = DEFAULT_MAX_ITERATIONS


@app.post("/api/github/connect")
async def github_connect(req: GitHubConnectRequest):
    """Validate GitHub credentials and cache the client."""
    global _github_client
    try:
        from naviprobe.integrations.github import GitHubClient
        if req.auth_mode == "pat":
            if not req.token:
                raise HTTPException(status_code=400, detail="Token is required for PAT auth")
            client = GitHubClient.from_pat(req.token)
        elif req.auth_mode == "app":
            if not req.app_id or not req.private_key:
                raise HTTPException(status_code=400, detail="App ID and private key are required")
            client = GitHubClient.from_app(req.app_id, req.private_key)
            if req.installation_id:
                await client.authenticate_installation(req.installation_id)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown auth mode: {req.auth_mode}")

        conn = await client.validate_connection()
        if not conn.valid:
            raise HTTPException(status_code=401, detail=conn.error or "Authentication failed")

        _github_client = client
        return {
            "status": "connected",
            "user": conn.user,
            "auth_mode": conn.auth_mode.value,
            "scopes": conn.scopes,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/github/status")
async def github_status():
    """Check if GitHub is connected."""
    if _github_client is None:
        return {"connected": False}
    try:
        conn = await _github_client.validate_connection()
        return {"connected": conn.valid, "user": conn.user, "auth_mode": conn.auth_mode.value}
    except Exception:
        return {"connected": False}


@app.get("/api/github/repos")
async def github_repos():
    """List repositories accessible to the authenticated user."""
    if _github_client is None:
        raise HTTPException(status_code=401, detail="GitHub not connected. POST /api/github/connect first.")
    try:
        repos = await _github_client.list_repos(per_page=50)
        return {"repos": [
            {
                "full_name": r.full_name, "name": r.name, "owner": r.owner,
                "default_branch": r.default_branch, "private": r.private,
                "language": r.language, "description": r.description,
                "html_url": r.html_url,
            }
            for r in repos
        ]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/github/repos/{owner}/{repo}/branches")
async def github_branches(owner: str, repo: str):
    """List branches for a repository."""
    if _github_client is None:
        raise HTTPException(status_code=401, detail="GitHub not connected")
    try:
        branches = await _github_client.list_branches(owner, repo)
        return {"branches": [
            {"name": b.name, "sha": b.sha, "protected": b.protected}
            for b in branches
        ]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/github/presets")
async def github_exclusion_presets():
    """List available file exclusion presets with their patterns."""
    from naviprobe.integrations.github.config import PRESET_PATTERNS
    return {
        "presets": {
            p.value: {
                "name": p.value,
                "pattern_count": len(patterns),
                "patterns": patterns[:10],
                "description": {
                    "libraries": "Third-party packages: node_modules, vendor, venv, dist, minified files",
                    "tests": "Test files and directories: test/, spec/, __tests__, *_test.py",
                    "docs": "Documentation: docs/, *.md, *.rst, CHANGELOG, LICENSE",
                    "build": "Build artifacts: build/, __pycache__, *.pyc, *.class, *.o",
                    "config": "Config files: .github/, Dockerfile, *.toml, CI configs",
                    "media": "Binary media: *.png, *.jpg, *.svg, *.woff, *.pdf",
                }.get(p.value, ""),
            }
            for p, patterns in PRESET_PATTERNS.items()
        }
    }


@app.post("/api/github/scan")
async def github_scan(req: GitHubScanRequest, bg: BackgroundTasks):
    """Trigger a SAST scan on a GitHub repository.

    Clones the repo, applies file exclusions, runs SAST, and stores results.
    """
    if _github_client is None:
        raise HTTPException(status_code=401, detail="GitHub not connected. POST /api/github/connect first.")

    # Validate owner/repo/branch shape up front (defense-in-depth; the git
    # clone sink validates again). Rejects flag-like or traversal values.
    import re as _re
    if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}",
                         req.repo_full_name or "") or ".." in req.repo_full_name:
        raise HTTPException(status_code=400,
                            detail="Invalid repo_full_name; expected 'owner/repo'.")
    if req.branch and (req.branch.startswith("-") or ".." in req.branch
                       or not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}", req.branch)):
        raise HTTPException(status_code=400, detail=f"Invalid branch: {req.branch!r}")

    scan_id = str(uuid.uuid4())[:8]
    logger.info(f"API: GitHub scan {scan_id} for {req.repo_full_name}@{req.branch or 'default'}")

    _scans[scan_id] = {
        "id": scan_id, "scan_type": "github-sast", "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repo_path": f"github:{req.repo_full_name}",
        "target_branch": req.branch,
        "finding_count": 0, "agent_log": [], "usage": {}, "error": "",
        "completed_at": "", "github": True,
    }

    bg.add_task(_run_github_scan_background, scan_id, req)
    return ScanResponse(
        id=scan_id, scan_type="github-sast", status="queued",
        created_at=_scans[scan_id]["created_at"],
        message=f"GitHub scan queued: {req.repo_full_name}@{req.branch or 'default'}",
    )


async def _run_github_scan_background(scan_id: str, req: GitHubScanRequest):
    """Run a GitHub scan in background."""
    _scans[scan_id]["status"] = "running"
    tracker = _make_tracker(scan_id)
    try:
        from naviprobe.integrations.github import GitHubScanConfig, run_github_scan

        config = GitHubScanConfig(
            repo_full_name=req.repo_full_name,
            branch=req.branch,
            preset_exclusions=req.preset_exclusions,
            custom_exclusions=req.custom_exclusions,
            use_naviprobeignore=req.use_naviprobeignore,
            budget=req.budget,
            max_iterations=req.max_iterations,
        )

        result = await run_github_scan(_github_client, config, tracker=tracker)

        _scans[scan_id]["status"] = result.get("status", "failed")
        _scans[scan_id]["finding_count"] = result.get("finding_count", 0)
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
        _scans[scan_id]["usage"] = result.get("usage", {})
        _scans[scan_id]["included_files"] = result.get("included_files", 0)
        _scans[scan_id]["excluded_patterns"] = result.get("excluded_patterns", 0)
        _scans[scan_id]["branch_scanned"] = result.get("branch", "")

        if result.get("intel_path"):
            _scans[scan_id]["intel_path"] = result["intel_path"]

        if result.get("error"):
            _scans[scan_id]["error"] = result["error"]

        # Store findings
        engagement = result.get("engagement")
        if engagement and engagement.findings:
            _scans[scan_id]["agent_log"] = engagement.agent_log
            for f in engagement.findings:
                _store_finding(scan_id, f)

        # Clean up clone dir after storing results
        clone_dir = result.get("clone_dir", "")
        if clone_dir:
            from naviprobe.integrations.github import GitHubClient
            GitHubClient.cleanup_clone(clone_dir)

    except Exception as e:
        logger.error(f"GitHub scan {scan_id} failed: {e}", exc_info=True)
        _scans[scan_id]["status"] = "failed"
        _scans[scan_id]["error"] = str(e)
        _scans[scan_id]["completed_at"] = datetime.now(timezone.utc).isoformat()


# ─── Dashboard ───────────────────────────────────────────────────────────────

_static_dir = os.path.join(os.path.dirname(__file__), "static")

@app.get("/")
async def dashboard():
    return FileResponse(os.path.join(_static_dir, "index.html"))

if os.path.isdir(_static_dir):
    app.mount("/static", StaticFiles(directory=_static_dir), name="static")
