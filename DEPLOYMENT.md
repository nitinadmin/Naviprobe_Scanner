# NaviProbe — Customer Deployment Guide

## Quick start (under 5 minutes)

```bash
# 1. Pull or build the image
docker build -t naviprobe .

# 2. Start the dashboard
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-your-key-here \
  naviprobe

# 3. Open http://localhost:8000
```

---

## Deployment scenarios

### Scenario 1: Scan a customer's GitHub repo (most common)

```bash
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  naviprobe
```

Then in the dashboard:
1. Click "New scan" → select "GitHub"
2. Paste the customer's GitHub PAT
3. Select the repo and branch
4. Configure exclusions (libraries, tests, etc.)
5. Click scan

No volume mounts needed — the container clones the repo internally and cleans up after.

### Scenario 2: Scan a local codebase

Mount the code directory into the container:

```bash
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v /path/to/customer/code:/repos/app:ro \
  naviprobe
```

Then scan `/repos/app` from the dashboard or CLI:

```bash
docker exec naviprobe naviprobe sast scan --repo /repos/app -v
```

### Scenario 3: DAST scan against a running application

The container needs network access to the customer's target app.

**Same Docker network** (target runs as a container):
```bash
# Create a shared network
docker network create scan-net

# Start the target
docker run -d --name target-app --network scan-net customer/app:latest

# Start NaviProbe on the same network
docker run -d \
  --name naviprobe \
  --network scan-net \
  -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v ./scope.yaml:/config/scope.yaml:ro \
  naviprobe
```

In the scope.yaml, use the container name as the host:
```yaml
approved_hosts:
  - target-app
approved_ports:
  - 8080
```

**Target on host machine** (not in Docker):
```bash
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  --add-host=host.docker.internal:host-gateway \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v ./scope.yaml:/config/scope.yaml:ro \
  naviprobe
```

In scope.yaml:
```yaml
approved_hosts:
  - host.docker.internal
  - localhost
approved_ports:
  - 3001
```

**Target on a remote server** (staging/dev environment):
```bash
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v ./scope.yaml:/config/scope.yaml:ro \
  naviprobe
```

In scope.yaml:
```yaml
approved_hosts:
  - staging.customer.com
approved_ports:
  - 443
approved_protocols:
  - https
exploitation_level: 2    # safe exploitation for staging
max_request_rate: 5       # go easy on staging infra
```

### Scenario 4: Full pipeline (SAST + DAST together)

```bash
docker run -d \
  --name naviprobe \
  -p 8000:8000 \
  --add-host=host.docker.internal:host-gateway \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v /path/to/code:/repos/app:ro \
  -v ./scope.yaml:/config/scope.yaml:ro \
  naviprobe
```

Then run the pipeline:
```bash
docker exec naviprobe naviprobe pipeline \
  --repo /repos/app \
  --target http://host.docker.internal:3001 \
  --scope /config/scope.yaml \
  -v
```

### Scenario 5: Docker Compose (full stack)

```bash
# Copy and configure
cp .env.example .env
# Edit .env: set ANTHROPIC_API_KEY

# Start everything
docker compose up -d

# With demo app for testing
docker compose --profile demo up -d
```

---

## Configuration reference

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | (required) | Anthropic API key |
| `LLM_PROVIDER` | `anthropic` | LLM provider: anthropic, openai, ollama |
| `LLM_MODEL` | `claude-sonnet-4-6` | Model to use |
| `OPENAI_API_KEY` | | OpenAI API key (if using openai provider) |
| `LOG_LEVEL` | `INFO` | Logging level: DEBUG, INFO, WARNING, ERROR |
| `NAVIPROBE_PORT` | `8000` | Dashboard port |
| `DB_ENABLED` | `true` | Enable SQLite persistence |
| `DATABASE_URL` | `sqlite:////data/naviprobe.db` | SQLite file path |

### Volume mounts

| Mount | Purpose |
|---|---|
| `-v ./scope.yaml:/config/scope.yaml:ro` | Scope configuration for DAST |
| `-v /path/to/code:/repos/app:ro` | Local codebase for SAST |
| `-v naviprobe-data:/data` | Persist scan data across restarts |

### Network access

The container needs outbound access to:
- `api.anthropic.com` (or `api.openai.com`) — LLM API calls
- `github.com` — if using GitHub integration
- Customer's target application — for DAST scanning

---

## Security considerations

- **Never bake API keys into the image.** Pass via `-e` or mount a `.env` file.
- **Mount code as read-only** (`:ro`) — NaviProbe only reads source, never writes.
- **Scope files are the safety boundary.** Review them before running DAST scans.
- **Use `exploitation_level: 1` or `2`** in customer environments. Level 3 (full exploitation) is for controlled test environments only.
- **Rate limit DAST scans** via `max_request_rate` in scope.yaml to avoid overwhelming customer infrastructure.
- **The container runs as a non-root user** (`naviprobe`) by default.
- **Scan results stay in the container** unless you mount a volume to `/data`. No data is sent externally except to the LLM API.
