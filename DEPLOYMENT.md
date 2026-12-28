# NaviProbe — Deployment Guide

NaviProbe runs locally in a single container. Deploy it to scan your own
internal, staging, or external systems — or systems you are explicitly
authorized to test on an engagement. Only ever point it at hosts you own or are
permitted to test; the scope file for each scan is your authorization record.

## Quick start (under 5 minutes)

```bash
# 1. Pull or build the image
docker build -t naviprobe .

# 2. Start the dashboard
docker run -d \
  --name naviprobe \
  -p 127.0.0.1:8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-your-key-here \
  naviprobe

# 3. Get the dashboard access token (auto-generated on first start; not your LLM key)
docker exec naviprobe cat /data/.api_token

# 4. Open http://localhost:8000 and paste that token when prompted
```

> Two secrets: the **LLM API key** (`ANTHROPIC_API_KEY`, above) lets NaviProbe
> call the model; the **dashboard token** (`NAVIPROBE_API_TOKEN`) is the password
> to NaviProbe's own UI/API and is auto-generated — you just read it to log in.
> Set `NAVIPROBE_API_TOKEN` only if you want to manage it yourself.

---

## Deployment scenarios

### Scenario 1: Scan a GitHub repo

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
| `NAVIPROBE_API_TOKEN` | (auto) | Bearer token for the API/dashboard. Blank = a unique token is generated on first run and persisted to `<data>/.api_token` (stable per install). Set a value to override. Read it with `docker compose exec naviprobe cat /data/.api_token` |
| `NAVIPROBE_TOKEN_FILE` | `<data>/.api_token` | Where the auto-generated per-install token is stored |
| `ANTHROPIC_API_KEY` | (required) | Anthropic API key |
| `LLM_PROVIDER` | `anthropic` | LLM provider: anthropic, openai, ollama |
| `LLM_MODEL` | `claude-sonnet-4-6` | Model to use |
| `OPENAI_API_KEY` | | OpenAI API key (if using openai provider) |
| `LOG_LEVEL` | `INFO` | Logging level: DEBUG, INFO, WARNING, ERROR |
| `NAVIPROBE_PORT` | `8000` | Dashboard port |
| `NAVIPROBE_TARGET_MODE` | `internal` | `internal` = scan internal + external sites you're authorized to test (private/LAN/intranet allowed; localhost reaches the Docker host). `public_only` = only public sites, internal/private/metadata IPs blocked (for shared/multi-tenant use). Legacy aliases `workstation`/`hosted` still work. See **Choosing a target mode** below |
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

## Choosing a target mode

`NAVIPROBE_TARGET_MODE` controls which hosts a scan is allowed to reach. Pick
the one that matches how you deploy NaviProbe.

| | `internal` (default) | `public_only` |
|---|---|---|
| Who drives it | your own team, on your network | a shared service with untrusted users |
| Internal / private / LAN / intranet targets | **allowed** | **blocked** |
| Public websites | allowed | allowed |
| `localhost` target | rewritten to the Docker host | blocked |
| Cloud metadata `169.254.169.254` | allowed (it's internal) | blocked |
| Scans its own loopback | **never** | **never** |

Legacy values `workstation` (= `internal`) and `hosted` (= `public_only`) still
work. In **both** modes the scanner refuses to scan its own loopback (the
NaviProbe container itself), and the per-scan **scope file is the authorization
record** — only list hosts you are permitted to test.

### Scanning internal sites (the common self-hosted case)

Run with the default `internal` mode and put the internal host in the scope:

```yaml
approved_hosts:
  - intranet.corp.local          # exact host, wildcard (*.corp.local),
  - 10.20.0.0/16                 # or a CIDR range are all accepted
approved_ports:
  - 443
  - 8080
approved_protocols:
  - https
  - http
max_request_rate: 10             # be gentle with production systems
exploitation_level: 1            # start detect-only; raise by agreement
allow_destructive_writes: false
```

**Network reachability:** the NaviProbe container must be able to *route* to the
internal target. With Docker's default bridge network it can reach hosts the
Docker host can reach. If an internal target isn't reachable:

- Add `--network host` (Linux) / `network_mode: host` in compose so the
  container shares the host's network and DNS, **or**
- Attach the container to a Docker network that can reach the target, **or**
- Ensure internal DNS resolves inside the container (mount `/etc/resolv.conf`
  or set `dns:` in compose) for intranet hostnames.

> The `localhost` rewrite is a convenience for scanning an app on the **Docker
> host** from inside the container — `http://localhost:PORT` is sent to
> `host.docker.internal`. To scan a service on another machine, use that
> machine's IP or hostname, not `localhost`.

### Running a shared / multi-tenant service (`public_only`)

Set `NAVIPROBE_TARGET_MODE=public_only` when untrusted users supply the targets
and must not be able to reach internal infrastructure. Internal/private/metadata
IPs are blocked even if listed in a scope, the `localhost` rewrite is off, and
per-customer scans should be partitioned with the `X-Customer-Id` header.

> Residual risk (public_only): the guard resolves the host, and the connection
> re-resolves independently, so it narrows but does not fully close a
> DNS-rebinding race. For high-assurance deployments, also run the container with
> egress firewall rules that deny your internal ranges.

---

## Security considerations

- **Never bake API keys into the image.** Pass via `-e` or mount a `.env` file.
- **Mount code as read-only** (`:ro`) — NaviProbe only reads source, never writes.
- **Scope files are the safety boundary.** Review them before running DAST scans.
- **Use `exploitation_level: 1` or `2`** in customer environments. Level 3 (full exploitation) is for controlled test environments only.
- **Rate limit DAST scans** via `max_request_rate` in scope.yaml to avoid overwhelming customer infrastructure.
- **The container runs as a non-root user** (`naviprobe`) by default.
- **Scan results stay in the container** unless you mount a volume to `/data`. No data is sent externally except to the LLM API.
