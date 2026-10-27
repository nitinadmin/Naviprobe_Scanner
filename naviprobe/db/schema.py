"""Database schema for NaviProbe — SQLite dialect.

Everything lives in a single SQLite database file (see ``db/connection.py``).
The vector-memory table is created separately by the vector store because it
depends on the sqlite-vec extension and the embedder's dimensionality.

Dialect notes vs. the original Postgres schema:
  - JSONB      → TEXT (JSON is stored as text; the connection layer encodes
                 dict/list params and decodes known JSON columns on read).
  - TIMESTAMPTZ→ TIMESTAMP (declared type; parsed back to datetime on read).
  - NOW()      → CURRENT_TIMESTAMP for column defaults; the NOW() function is
                 also registered for use inside INSERT/UPDATE statements.
  - Partial indexes (``WHERE status = 'queued'``) are supported by SQLite.
"""

SCHEMA_SQL = """
-- Engagements (scans)
CREATE TABLE IF NOT EXISTS engagements (
    id              TEXT PRIMARY KEY,
    customer_id     TEXT NOT NULL DEFAULT 'default',
    project_id      TEXT NOT NULL DEFAULT '',
    scan_type       TEXT NOT NULL DEFAULT 'sast_full',
    status          TEXT NOT NULL DEFAULT 'queued',
    repo_path       TEXT NOT NULL DEFAULT '',
    scan_mode       TEXT NOT NULL DEFAULT 'full',

    -- Timing
    started_at      TIMESTAMP,
    completed_at    TIMESTAMP,

    -- Results
    finding_count   INTEGER NOT NULL DEFAULT 0,
    error           TEXT NOT NULL DEFAULT '',
    agent_log       TEXT NOT NULL DEFAULT '[]',

    -- Usage (for billing)
    total_input_tokens   INTEGER NOT NULL DEFAULT 0,
    total_output_tokens  INTEGER NOT NULL DEFAULT 0,
    total_tokens         INTEGER NOT NULL DEFAULT 0,
    total_llm_calls      INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd   REAL NOT NULL DEFAULT 0.0,
    duration_secs        REAL NOT NULL DEFAULT 0.0,
    agent_usage          TEXT NOT NULL DEFAULT '[]',

    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- customer_id leads every tenant-scoped index so per-tenant queries stay fast.
CREATE INDEX IF NOT EXISTS idx_engagements_customer ON engagements(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_engagements_status ON engagements(customer_id, status);
CREATE INDEX IF NOT EXISTS idx_engagements_project ON engagements(customer_id, project_id);

-- Findings
CREATE TABLE IF NOT EXISTS findings (
    id                  TEXT PRIMARY KEY,
    customer_id         TEXT NOT NULL DEFAULT 'default',
    engagement_id       TEXT NOT NULL REFERENCES engagements(id),
    project_id          TEXT NOT NULL DEFAULT '',
    source              TEXT NOT NULL DEFAULT 'sast',

    -- Core fields
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    severity            TEXT NOT NULL DEFAULT 'medium',
    confidence          REAL NOT NULL DEFAULT 0.8,
    cwe_id              TEXT NOT NULL DEFAULT '',
    cwe_name            TEXT NOT NULL DEFAULT '',

    -- Location (SAST)
    file_path           TEXT NOT NULL DEFAULT '',
    line_number         INTEGER NOT NULL DEFAULT 0,
    code_snippet        TEXT NOT NULL DEFAULT '',

    -- Endpoint (DAST)
    endpoint            TEXT NOT NULL DEFAULT '',
    method              TEXT NOT NULL DEFAULT '',
    evidence            TEXT NOT NULL DEFAULT '',

    -- Taint data (SAST→DAST handoff)
    sink_info           TEXT,

    -- Correlation
    correlation_status  TEXT NOT NULL DEFAULT 'uncorrelated',
    correlated_finding_id TEXT NOT NULL DEFAULT '',

    -- Remediation
    remediation         TEXT NOT NULL DEFAULT '',
    reasoning           TEXT NOT NULL DEFAULT '',

    -- Metadata
    agent_name          TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_customer ON findings(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(customer_id, engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(customer_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(customer_id, project_id);
CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(customer_id, source);
CREATE INDEX IF NOT EXISTS idx_findings_cwe ON findings(customer_id, cwe_id);

-- Run-state ledger — makes scans resumable and incremental. One row per scan;
-- records which files were scanned and which endpoints were tested so a crashed
-- run can resume and a re-scan only touches changed shards.
CREATE TABLE IF NOT EXISTS run_ledger (
    engagement_id     TEXT PRIMARY KEY REFERENCES engagements(id),
    customer_id       TEXT NOT NULL DEFAULT 'default',
    status            TEXT NOT NULL DEFAULT 'running',   -- running|completed|failed
    scanned_files     TEXT NOT NULL DEFAULT '[]',        -- files SAST has analyzed
    tested_endpoints  TEXT NOT NULL DEFAULT '[]',        -- endpoints DAST has probed
    shard_state       TEXT NOT NULL DEFAULT '{}',        -- per-shard progress
    updated_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ledger_customer ON run_ledger(customer_id, updated_at DESC);

-- Job queue. A scan is decomposed into prioritized shard jobs that workers
-- claim one at a time. On SQLite the pool serialises access, so a claim is a
-- guarded SELECT-then-UPDATE rather than SELECT ... FOR UPDATE SKIP LOCKED.
CREATE TABLE IF NOT EXISTS jobs (
    id            TEXT PRIMARY KEY,
    customer_id   TEXT NOT NULL DEFAULT 'default',
    scan_id       TEXT NOT NULL,                    -- parent engagement id
    job_type      TEXT NOT NULL,                    -- sast_shard | dast_batch
    status        TEXT NOT NULL DEFAULT 'queued',   -- queued|running|completed|failed
    priority      INTEGER NOT NULL DEFAULT 100,     -- lower = higher priority
    payload       TEXT NOT NULL DEFAULT '{}',       -- shard spec (files, budget, …)
    attempts      INTEGER NOT NULL DEFAULT 0,
    max_attempts  INTEGER NOT NULL DEFAULT 3,
    locked_by     TEXT NOT NULL DEFAULT '',         -- worker id holding the job
    locked_at     TIMESTAMP,
    error         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Partial index over the hot path: the claim query only scans queued rows.
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON jobs(priority, created_at)
    WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_jobs_scan ON jobs(scan_id);
CREATE INDEX IF NOT EXISTS idx_jobs_customer ON jobs(customer_id, status);
"""
