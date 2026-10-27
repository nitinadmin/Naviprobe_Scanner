# NaviProbe Demo Environment

Intentionally vulnerable FastAPI app + scope configuration for demonstrating NaviProbe's SAST→DAST kill chain.

**WARNING**: This app contains deliberate security vulnerabilities. Run locally only. Never expose to a network.

## Vulnerabilities included

| # | Type              | Endpoint              | CWE   | Severity |
|---|-------------------|-----------------------|-------|----------|
| 1 | SQL injection     | GET /api/users/search | CWE-89 | critical |
| 2 | SQL injection     | POST /api/login       | CWE-89 | critical |
| 3 | Command injection | GET /api/tools/ping   | CWE-78 | critical |
| 4 | Path traversal    | GET /api/files        | CWE-22 | high     |
| 5 | Stored XSS        | POST /api/feedback    | CWE-79 | high     |
| 6 | Hardcoded AWS key | app.py line 29        | CWE-798| medium   |
| 7 | Hardcoded DB pass | app.py line 31        | CWE-798| medium   |
| 8 | Vulnerable dep    | requests 2.25.0       | CVE-2023-32681 | medium |

Plus one safe endpoint (GET /api/users/{id}) that uses parameterized queries — NaviProbe should NOT flag this.

## Quick start

```bash
# From the project root:
cd demo
./run.sh

# Or manually:
cd demo/vulnerable_app
pip install -r requirements.txt
uvicorn app:app --port 3001
```

The app starts at http://localhost:3001. Verify with:
```bash
curl http://localhost:3001/api/users/search?q=admin
```

## Running NaviProbe against it

**Full pipeline (recommended for demos):**
```bash
naviprobe pipeline \
  --repo ./demo/vulnerable_app \
  --target http://localhost:3001 \
  --scope demo/scope.yaml \
  -v
```

**Two-step with intel export:**
```bash
# Step 1: SAST — finds vulns in source, exports intel
naviprobe sast scan --repo ./demo/vulnerable_app --export-intel intel.json -v

# Step 2: DAST — attacks live app armed with SAST intel
naviprobe dast scan --target http://localhost:3001 --scope demo/scope.yaml --intel intel.json -v
```

**Dashboard:**
```bash
naviprobe api
# Open http://localhost:8000
```

## Scope configuration

The `scope.yaml` limits what NaviProbe's DAST agents can do:

- `approved_hosts`: only localhost/127.0.0.1
- `approved_ports`: 3001, 3000
- `exploitation_level: 3` — full exploitation for demo (extract data, chain exploits)
- `allow_destructive_writes: false` — no PUT/DELETE
- `max_request_rate: 20` — won't overwhelm the demo app

## What to expect

SAST finds 7-8 findings from source analysis. Each includes tainted parameter maps, sink types, and suggested payloads.

DAST (armed with SAST intel) confirms 3-5 of those findings with actual exploit evidence: SQL injection returns all users, command injection runs `id`, path traversal reads /etc/passwd.

The Correlations tab in the dashboard shows SAST↔DAST pairs side by side — code vulnerability on the left, runtime exploit on the right.
