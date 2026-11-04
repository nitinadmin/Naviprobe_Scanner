# NaviProbe

**AI-powered adversarial security testing platform.**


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


-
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
