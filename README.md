# NaviProbe

**AI-powered adversarial security testing platform.**

Solo founder prototype — Phase 1 (weeks 1–8).

---

## Quick Start (Docker — recommended)

The whole app runs in one container. The database is a single SQLite file on a
volume (nothing to provision) and the vector memory uses the bundled
`sqlite-vec` extension. **All you provide is an LLM key.**

```bash
# Build
docker build -t naviprobe .

# Run — pass your key, persist data in a named volume
docker run -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v naviprobe-data:/data \
  naviprobe

# → open http://localhost:8000
```

Prefer to enter the key after it's running (e.g. you didn't want it in your
shell history)? Start it without a key and set it from the API:

```bash
curl -X POST localhost:8000/api/config/llm \
  -H 'content-type: application/json' \
  -d '{"provider":"anthropic","api_key":"sk-ant-..."}'
```

Or with Compose (also starts the demo vulnerable app):

```bash
cp .env.example .env          # add ANTHROPIC_API_KEY
docker compose --profile demo up
```

See **DOCKER.md** for the full container guide.

---

## Quick Start (local Python)

```bash
# 1. Clone and install
cd naviprobe
pip install -e ".[dev]"

# Optional: deterministic JS/TS taint tracing (multi-language SAST).
# Without it, JS/TS degrades gracefully to LLM-driven tracing + sink hints.
# Kept optional because it pulls native tree-sitter grammars.
#   pip install -e ".[dev,treesitter]"

# 2. Set your LLM API key
cp .env.example .env
# Edit .env → set ANTHROPIC_API_KEY or OPENAI_API_KEY

# 3. Run your first scan
naviprobe sast scan --repo ./demo/vulnerable_app

# 4. With verbose reasoning (the demo moment)
naviprobe sast scan --repo ./demo/vulnerable_app -v

# 5. Run just one agent
naviprobe sast scan --repo ./demo/vulnerable_app --agents injection_tracer

# 6. Save findings to JSON
naviprobe sast scan --repo ./demo/vulnerable_app --output findings.json

# 7. Export SAST→DAST intel for handoff
naviprobe sast scan --repo ./demo/vulnerable_app --export-intel intel.json

# 8. Quick scan (changed files only)
naviprobe sast scan --repo ./demo/vulnerable_app --mode quick

# 9. With token budget enforcement
naviprobe sast scan --repo ./demo/vulnerable_app --budget 100000

# 10. With cost cap
naviprobe sast scan --repo ./demo/vulnerable_app --cost-budget 0.50
```

## What You'll See

The demo vulnerable app has 8 intentional vulnerabilities. NaviProbe's agents will find:

- **SQL Injection** in `/api/users/search` and `/api/login` — tainted params traced from HTTP input to raw SQL string interpolation
- **Command Injection** in `/api/tools/ping` — user input passed to `subprocess.run(shell=True)`
- **Path Traversal** in `/api/files` — unvalidated file path from query param
- **Stored XSS** in `/api/feedback` — user content rendered as raw HTML
- **Hardcoded AWS credentials** — `AKIAIOSFODNN7EXAMPLE` in source
- **Hardcoded DB password** — `super_secret_production_password_123`
- **Vulnerable dependency** — `requests==2.25.0` has CVE-2023-32681

The key differentiator: each finding includes the **LLM reasoning trace** (use `-v`), the **tainted parameter chain** (which HTTP param flows into which dangerous sink), and **suggested DAST payloads** for runtime confirmation.

## Architecture

```
naviprobe/
├── naviprobe/
│   ├── shared/
│   │   ├── contracts/      ← Finding, TargetScope, Engagement (Pydantic v2)
│   │   ├── activity.py     ← Customer-facing event stream
│   │   ├── config.py       ← Settings from env vars
│   │   └── logging_config.py ← File-based debug logging
│   ├── llm/
│   │   ├── client.py       ← LLM client abstraction (Anthropic / OpenAI / Ollama)
│   │   ├── metered.py      ← Token metering wrapper (billing enforcement)
│   │   └── resilient.py    ← Retry, timeout, budget enforcement
│   ├── sast/
│   │   ├── agents/         ← Injection Tracer, Secrets Scanner, Dependency Auditor
│   │   ├── tools/          ← Typed code analysis tools (read, search, trace, record)
│   │   ├── workspace.py    ← Isolated scan workspace (full + quick scan modes)
│   │   ├── orchestrator.py ← Runs all agents, collects findings, error isolation
│   │   └── export.py       ← SAST→DAST intel export (JSON handoff)
│   ├── dast/               ← TODO: week 5-6
│   ├── orchestration/      ← TODO: week 7
│   └── cli.py              ← Typer CLI with Rich output
├── demo/vulnerable_app/    ← Intentionally vulnerable FastAPI app
└── docker-compose.yml      ← NaviProbe (SQLite) + demo vulnerable app
```

## New in Week 3-4: SAST Hardening

### Resilient LLM Client (`naviprobe/llm/resilient.py`)

Every LLM call now goes through `ResilientLLMClient`:

- **Automatic retry** with exponential backoff + jitter for transient failures (rate limits, 5xx, timeouts)
- **Error classification**: retryable (rate limits, server errors) vs fatal (auth, bad request)
- **Per-call timeout**: configurable via `--timeout` (default 120s)
- **Token budget enforcement**: hard stop before overspend (`--budget 100000`)
- **Cost budget enforcement**: cap by dollar amount (`--cost-budget 0.50`)

### Quick Scan Mode (`--mode quick`)

Only scans files changed since a git ref:

```bash
# Scan only files changed since last commit
naviprobe sast scan --repo ./my-app --mode quick

# Scan files changed since a specific ref
naviprobe sast scan --repo ./my-app --mode quick --git-ref main
```

Falls back to full scan gracefully if git is unavailable or the ref doesn't exist.

### SAST→DAST Intel Export (`--export-intel`)

Exports a structured JSON package that DAST agents will consume:

```bash
naviprobe sast scan --repo ./demo/vulnerable_app --export-intel intel.json
```

The intel package contains:
- **Endpoint attack surface**: every HTTP endpoint with tainted parameters, organized by severity
- **Sink mappings**: which parameters flow into which dangerous sinks (SQL, OS command, file read, etc.)
- **Suggested payloads**: per-endpoint test payloads grouped by attack class
- **Secret intel**: discovered credentials DAST might use or verify
- **Dependency intel**: vulnerable packages that might have runtime impact

### Hardened Agent Runner

- **Robust JSON parsing**: 4-strategy recovery (direct parse → strip fences → extract first `{...}` → fix trailing commas)
- **Per-agent error isolation**: if one agent crashes, the others still run
- **Structured error reporting**: `AgentResult.error` captures what went wrong
- **Budget checks between iterations**: stops gracefully before overspend

---

## The Demo Script (for VCs and prospects)

```
1. "Here's a FastAPI app with some security issues."
   → Show demo/vulnerable_app/app.py briefly

2. "Let's run NaviProbe's SAST scanner."
   → naviprobe sast scan --repo ./demo/vulnerable_app -v

3. "Traditional SAST would find the hardcoded secret.
    NaviProbe traces the tainted parameter from the HTTP endpoint
    through two function calls into the raw SQL query."
   → Point to the injection_tracer findings with taint chain

4. "Each finding includes payloads DAST can use to confirm
    exploitability at runtime."
   → Show the suggested_payloads in the sink_info

5. "And here's the intel package for DAST handoff."
   → naviprobe sast scan --repo ./demo/vulnerable_app --export-intel intel.json
   → Show the structured endpoint/taint/payload data

6. "Now point it at YOUR code."
   → naviprobe sast scan --repo ~/customer-repo -v
```

---

## Phase 1 Roadmap (Solo Founder, 8 Weeks)

### ✅ Week 1-2: Foundation
- [x] Project scaffolding, shared contracts
- [x] LLM client abstraction (Anthropic / OpenAI / Ollama)
- [x] SAST typed tools (read_source_file, search_code_pattern, etc.)
- [x] Agent runner (ReAct loop)
- [x] Workspace isolation
- [x] CLI with Rich output
- [x] Demo vulnerable app

### ✅ Week 3-4: SAST Hardening
- [x] Resilient LLM client (retry, timeout, budget enforcement)
- [x] Robust JSON parsing (4-strategy recovery)
- [x] Per-agent error isolation
- [x] SAST→DAST intel export (structured JSON for handoff)
- [x] Full scan vs quick scan (git-diff integration)
- [x] Token budget + cost budget enforcement
- [ ] Test against Juice Shop and DVWA source code
- [x] Tune agent prompts based on real results

### ✅ Week 5-6: DAST Module
- [x] DAST typed tools (HttpRequestTool, RunScannerTool, RecordFindingTool)
- [x] ToolExecutor with TargetScope validation on every HTTP request
- [x] DAST Recon agent (endpoint discovery + SAST verification)
- [x] DAST Application agent (OWASP attacks, armed with SAST sink maps)
- [x] DAST Chaining agent (connect findings across layers)
- [x] SAST→DAST intel loader (read SAST findings, inject into DAST prompts)

### ✅ Week 7: Orchestration API
- [x] FastAPI endpoints: POST /scan/sast, POST /scan/dast, GET /scan/{id}, GET /findings
- [x] Engagement state machine (queued → running → completed/failed)
- [x] Live activity event streaming (GET /api/scans/{id}/events)
- [ ] GitHub webhook handler (push event → SAST trigger)

### ✅ Week 8: Dashboard + Demo Prep
- [x] React SPA: scan list, findings list, finding detail (dark/light hybrid theme)
- [x] Finding detail: LLM reasoning trace, code snippet, curl reproduction
- [x] SAST↔DAST correlation view (paired side-by-side display)
- [x] Demo repo (README, run script, scope.yaml, polished vulnerable app)
- [x] Demo script (12-15 min walkthrough with talking points + FAQ)
- [ ] First internal demo

### ✅ Week 9-10: Adversarial Validation Layer

Two adversarial agents that re-examine findings before they are trusted —
one on the **input** side (SAST), one on the **output** side (DAST). Their job
is to *attack our own findings*: assume each is a false positive and try to
prove it. This is what turns "the LLM flagged something" into "we verified it."

- [x] **Input Adversary — SAST Finding Validator.** For each SAST finding, adversarially
  re-checks the *input side*: does attacker-controlled input genuinely reach the
  sink, or does the taint chain break? Looks for sanitizers, parameterized
  queries, type coercion, allow-lists, and framework escaping the injection
  tracer may have missed. Emits `validated` / `rejected` / `needs_runtime_proof`
  with an adjusted confidence. Rejected findings are demoted (confidence capped
  below 0.1), not dropped: they're still handed to DAST — sorted last and flagged
  "test last / likely false positive" — so a wrong rejection never silently hides
  a real vulnerability, and a DAST confirmation of a SAST-rejected finding becomes
  a high-value signal.
  _(Built: `sast/validation.py`, `sast/tools/validation_tools.py`,
  `SAST_VALIDATOR_PROMPT`; runs as a post-pass in the SAST orchestrator; CLI
  `--validate/--no-validate`.)_
- [x] **Output Adversary — DAST Finding Validator.** For each DAST finding, adversarially
  re-checks the *output/evidence side*: does the response actually prove
  exploitation, or is it a reflected error, a coincidental string match, or a
  generic error page? Re-issues a controlled confirmation request alongside a
  benign control request and compares the two (differential check) before
  confirming. Downgrades or rejects findings whose evidence doesn't hold up;
  rejected findings are demoted (confidence < 0.1), not dropped.
  _(Built: `dast/validation.py`, `dast/tools/validation_tools.py`,
  `DAST_VALIDATOR_PROMPT`; runs as a post-pass in the DAST orchestrator over
  exploit findings, re-testing through the scope-checked `http_request`.)_
- [x] Shared `ValidationVerdict` contract (`status`, `confidence_delta`, `rationale`,
  `evidence`) added to `shared/contracts`, stamped onto each `Finding`.
- [x] Wire both validators as a post-pass in the SAST and DAST orchestrators
  (run after the finding-producing agents, before persistence/intel export).
- [x] Surface validation status in the dashboard finding detail and the audit log.
  _(Source-agnostic: verdict pills + rationale + review caution in the finding
  detail, verdict pills in the tables, a validation summary strip, live
  `validation_recorded` events, and line-by-line results in logs + agent_log —
  all render DAST verdicts too. The DAST validator's confirmation/control
  requests are captured in the audit trail. SAST↔DAST correlation is back-linked
  onto both sides and shown in the Correlations tab + finding detail; the
  SAST-rejected → DAST-confirmed disagreement is logged as a high-value signal.)_

### 🔜 Week 11-13: SAST Coverage Expansion (OWASP Top 10:2025)

Phase 1 ships 3 detection agents (injection_tracer, secrets_scanner,
dependency_auditor). Mapped against OWASP Top 10:2025, that fully covers only
A05 (Injection) and partially covers A01, A03, A04, A07. This phase adds the
SAST-addressable gap as new detection agents. (A06 Insecure Design and A09
Logging/Alerting are weak static-analysis fits — left to design review and the
DAST/ops side. A01/A02 are also DAST strengths, so lean on SAST↔DAST
correlation there rather than SAST alone.)

Build order is high-signal-first:

- [x] **Access-control agent** _(built: `access_control_auditor`)_ → A01 Broken Access Control. Missing authorization
  checks, IDOR (CWE-639), function-level access control (CWE-862). Upgrades A01
  from partial (path-traversal / SSRF taint only) to covered.
- [x] **Crypto-misuse agent** _(built: `crypto_auditor`)_ → A04 Cryptographic Failures. Weak algorithms
  (MD5/SHA1/DES/ECB), bad randomness, hardcoded IVs, missing TLS (CWE-327/330).
- [x] **Auth / session agent** _(built: `auth_session_auditor`)_ → A07 Authentication Failures. Weak session
  handling, JWT verification gaps, missing MFA, missing rate limiting on auth.
- [x] **Deserialization / integrity agent** _(built: `integrity_auditor`)_ → A08 Software/Data Integrity Failures.
  Unsafe `pickle` / `yaml.load`, untrusted-data-to-code paths (CWE-502).
- [ ] **Misconfiguration agent** → A02 Security Misconfiguration. Debug flags,
  permissive CORS, missing security headers, insecure framework defaults, IaC.
- [ ] **Exceptional-conditions agent** → A10 Mishandling of Exceptional Conditions.
  Empty catch blocks, fail-open logic, swallowed errors (new-in-2025 category).
- [ ] **Extend `dependency_auditor` → supply-chain agent** for A03 Software Supply
  Chain Failures: dependency pinning, typosquatting, build/release integrity,
  SBOM — broadens the existing agent beyond known-vuln components.

Result: SAST grows from 3 → ~9 detection agents (10 with the Week 9-10 validator).
If sequencing, ship the first four (access-control, crypto, auth, deserialization)
first — high-signal and reliable under static analysis; misconfig and
exceptional-conditions follow.

### 🔜 Multi-language SAST (tree-sitter backend)

The deterministic taint tracer (`trace_data_flow`) parses source with Python's
`ast`, so automatic source→sink traces only work on Python. On any other
language the tool now returns per-language sink *hints* and the agent traces
taint via read + `search_code_pattern` (done — `sast/tracers/registry.py`,
graceful degradation, no silent empty results). But customer apps are Node/TS,
Java, Go, PHP, etc., so a real deterministic backend across languages is needed.

- [x] **Language dispatch + graceful degradation.** `trace_data_flow` detects the
  file's language and, when there's no deterministic backend, returns actionable
  sink hints instead of an empty result. Injection prompt updated; a
  non-deterministic result is explicitly *not* evidence of safety.
- [x] **Tree-sitter tracer backend (JavaScript/TypeScript).** `sast/tracers/treesitter.py`
  behind the registry (`tree-sitter` + `tree-sitter-languages`). Intraprocedural
  taint over the CST: request sources → tainted vars (incl. destructuring) →
  dangerous sinks (SQLi, command injection, XSS incl. innerHTML, LFI, SSRF).
  Emits the same trace format as the Python tracer. Java/Go/PHP next.
- [ ] **Tree-sitter: Java, Go, PHP** — add grammars + per-language sink queries.
- [ ] **Language-keyed sink taxonomy.** Promote `DANGEROUS_SINKS` to `SINKS[language]`
  (JS/TS, Java, Go, Ruby, PHP…), mapped onto the existing `SINK_YIELDS` model so
  the DAST intelligence engine's chaining keeps working across languages.
- [ ] **Order:** JavaScript/TypeScript first (covers Juice Shop and most web apps),
  then Java, Go, PHP. Consider Semgrep (taint mode) as a supplementary backend if
  broad language coverage is needed faster than per-language queries can be written.

### 🔜 Week 14-17: Durable Memory & Scale (1M+ LOC targets)

Two distinct problems: (1) never lose a customer's memory across scans, and
(2) run against applications of at least 1M lines. The context manager only
bounds a single agent's *conversation* — it is thrown away at the end of a run
and never touches the vector DB. `naviprobe/memory/` (engine + sqlite-vec/qdrant +
Voyage/OpenAI/local embedders) is fully built but wired to nothing. Do these in
order — each unblocks the next.

**(a) Customer identity + durable primary store** _(prerequisite)_
- [ ] Add `customer_id` to engagements/contracts and thread it through the SAST/DAST
  orchestrators and the API. Nothing has a customer identity today, so per-customer
  memory can't be partitioned — or deleted (`forget_customer`) for compliance.
- [x] Local SQLite is the default primary store (`DB_ENABLED=true`). The API
  still keeps scans/findings in in-memory dicts (`_scans`, `_findings`) as a fast
  path, but they are also persisted to SQLite and survive restarts
  set — persist scans, findings, and validation verdicts durably.

**(b) Wire the memory engine — persistence + recall** _(delivers "don't lose customer memory")_
- [ ] After validation, persist findings and verdicts via `remember_finding` /
  `remember_exploit_chain` — including rejected verdicts, so the validator stays
  consistent across scans.
- [ ] Before agents run, `recall_for_sast` / `recall_for_dast` and inject
  `RecalledContext.for_sast_prompt()` / `for_dast_prompt()` into agent context so
  each scan benefits from prior ones.
- [ ] Close the learning loop with `apply_feedback` / `mark_reused` when a recalled
  memory proves right or wrong (e.g. DAST confirms a SAST-rejected finding).
- [x] Config: expose `memory_enabled` + backend (sqlite_vec/qdrant) + embedder. Note the
  real embedders (Voyage/OpenAI) need API keys and cost per token; `LocalHashEmbedder`
  is offline/testing only.

**(c) Codebase indexing + retrieval + resumable sharding** _(the 1M+ LOC scale piece — new work)_
- [x] **Quick win — whole-repo lexical search.** `search_code_pattern` no longer caps at
  the first 200 files: it covers the entire repo (12k-file safety bound), supports
  `directory` scoping and `max_results` pagination, caches file contents so repeated
  searches are fast, and has an opt-in ripgrep fast-path (`NAVIPROBE_USE_RIPGREP`).
  Makes ~200k LOC genuinely searchable today; the semantic indexer below is the
  1M-LOC answer.
- [ ] Bulk repo indexer: chunk + embed the codebase into the vector store (one-time,
  then incremental). 1M LOC is tens of millions of tokens — it can never be
  context-resident, so retrieval is mandatory, not optional.
- [ ] `recall_code` semantic-search tool for agents, alongside the lexical
  `search_code_pattern`, so agents retrieve the ~20 relevant files instead of
  scanning linearly.
- [ ] Sharding + prioritization: entry points / routes / changed files first; shard
  the scan across many agent runs. (`ScanMode` quick/changed-files is the seed.)
- [ ] Resumable run-state ledger: persist scanned files + tested endpoints + results
  so a long scan resumes and never repeats work.
- [ ] DAST at scale: batch endpoints across runs and keep a persistent tested-endpoint
  ledger — a 1M-LOC app's attack surface (thousands of endpoints) can't live in a
  single context.

### 🔜 Remaining Interfaces / Integration Gaps (carried over)

These are built-but-unwired or explicitly stubbed:

- [ ] **Memory subsystem wiring.** `naviprobe/memory/` is complete but called by nothing.
  Now scoped as **Week 14-17 (a)+(b)** above — needs `customer_id` + durable storage
  first, then `remember_*` / `recall_*` wired into the orchestrators and
  `memory_enabled` exposed through the CLI/API.
- [ ] **GitHub webhook handler.** `/api/github/{connect,status,repos,scan}` exist,
  but the `push event → SAST trigger` webhook endpoint from the Week 7 roadmap
  is not implemented.
- [ ] **`.naviprobeignore` negation.** `integrations/github/config.py` parses ignore
  files but does not yet honor `!` negation patterns.
- [ ] **Scanner integrations.** `nmap`/`nuclei`/`nikto`/`sqlmap`/`ffuf` paths are
  configurable and the `run_scanner` tool is scope-gated, but the external
  scanner adapters themselves are not yet implemented.

### CLI Reference

```bash
# Full scan (default)
naviprobe sast scan --repo ./app

# Quick scan — changed files only
naviprobe sast scan --repo ./app --mode quick --git-ref main

# Export SAST→DAST intel
naviprobe sast scan --repo ./app --export-intel intel.json

# Budget enforcement
naviprobe sast scan --repo ./app --budget 100000          # token limit
naviprobe sast scan --repo ./app --cost-budget 0.50       # USD limit

# Resilience tuning
naviprobe sast scan --repo ./app --max-retries 5 --timeout 60

# Everything at once
naviprobe sast scan --repo ./app -v \
  --output findings.json \
  --export-intel intel.json \
  --mode quick --git-ref main \
  --budget 200000 --max-retries 3 --timeout 90
```
