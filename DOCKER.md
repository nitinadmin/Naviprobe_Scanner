# Running NaviProbe in Docker

NaviProbe ships as a single self-contained container. Everything — the API, the
dashboard, the SAST/DAST engines, the database, and the vector memory — runs
inside one image. **The database is a SQLite file on a mounted volume, so there
is nothing to provision.** The only thing you supply is an LLM API key.

---

## 1. Build the image

```bash
docker build -t naviprobe .
```

The image bundles `git` (repo access), `ripgrep` (fast repo search), and the
`sqlite-vec` extension (vector memory). If `sqlite-vec` can't be loaded on your
platform, memory automatically falls back to a pure-Python cosine search — no
configuration needed.

---

## 2. Run it (just add your key)

```bash
docker run -p 127.0.0.1:8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v naviprobe-data:/data \
  naviprobe
```

Then open **http://localhost:8000**.

- `-p 127.0.0.1:8000:8000` — binds the dashboard to loopback only, so it isn't
  exposed on your network. Drop the `127.0.0.1:` prefix only if you deliberately
  want LAN access (the API then relies solely on the bearer token).
- `-e ANTHROPIC_API_KEY=...` — your LLM key (use `OPENAI_API_KEY` with
  `-e LLM_PROVIDER=openai` for OpenAI).
- `-v naviprobe-data:/data` — persists the SQLite database (scans, findings,
  and vector memory) across restarts. Omit it for an ephemeral run.

### The API token

Every request needs a bearer token. If you don't set `NAVIPROBE_API_TOKEN`,
NaviProbe generates a unique one for this install on first start and saves it to
the data volume (`/data/.api_token`) — stable across restarts. Read it with:

```bash
docker exec naviprobe cat /data/.api_token
```

Or set your own fixed value with `-e NAVIPROBE_API_TOKEN=...` (it always wins).
Paste the token when the dashboard prompts, or send it as
`Authorization: Bearer <token>` on API calls.

### Set the key at runtime instead of `-e`

Easiest: open the dashboard and click **Add API key** in the header (or the
banner shown when no key is set), pick your provider, and paste the key. It's
held in memory only and takes effect on your next scan.

You can also do it from the API directly:

```bash
# check status
curl localhost:8000/api/config/llm
# {"provider":"anthropic","model":"...","key_configured":false,...}

# set the key
curl -X POST localhost:8000/api/config/llm \
  -H 'content-type: application/json' \
  -d '{"provider":"anthropic","api_key":"sk-ant-..."}'
```

`GET /api/health` reports `"llm_configured": true|false` so you can tell at a
glance whether a key is set.

---

## 3. Docker Compose

```bash
cp .env.example .env          # add ANTHROPIC_API_KEY
docker compose up             # dashboard on http://localhost:8000
docker compose --profile demo up   # also starts the vulnerable demo app on :3001
```

`.env` is optional — if it's missing, pass the key via `-e`/`environment` or set
it at runtime. The SQLite database lives in the `naviprobe-data` named volume.

---

## 4. Scanning your own code

Mount a local repository read-only and point a SAST scan at it:

```bash
docker run -p 127.0.0.1:8000:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v naviprobe-data:/data \
  -v /path/to/your/repo:/repos/myapp:ro \
  naviprobe

# then, in another shell:
docker exec -it naviprobe naviprobe sast scan --repo /repos/myapp --db
```

With Compose, set `SCAN_REPO_PATH=/path/to/your/repo` before `docker compose up`
to mount it at `/repos`.

---

## 5. Scanning a running app (DAST)

You don't need to hand-write a scope file: in the dashboard's **New scan → DAST**
form, choose **Build a scope** and fill in the approved hosts/ports — NaviProbe
writes the scope YAML for you and uses it for the scan. The CLI path below is
for when you already have a scope file.

To let the container reach an app running on your host, use
`host.docker.internal`:

```bash
docker run --rm \
  -e ANTHROPIC_API_KEY=sk-ant-... \
  -v naviprobe-data:/data \
  -v ./scopes:/config:ro \
  naviprobe \
  naviprobe dast scan --target http://host.docker.internal:3001 --scope /config/local-workstation.yaml --db
```

---

## 6. Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | *(empty)* | Anthropic key (or set at runtime) |
| `OPENAI_API_KEY` | *(empty)* | OpenAI key (with `LLM_PROVIDER=openai`) |
| `LLM_PROVIDER` | `anthropic` | `anthropic` \| `openai` \| `ollama` |
| `LLM_MODEL` | `claude-sonnet-4-6` | model id |
| `NAVIPROBE_API_TOKEN` | *(auto)* | Bearer token. Blank = auto-generated per install at `/data/.api_token` (stable); set to override |
| `NAVIPROBE_TARGET_MODE` | `internal` | `internal` = scan internal + external authorized targets; `public_only` = public sites only (internal/metadata IPs blocked). See DEPLOYMENT.md |
| `NAVIPROBE_PORT` | `8000` | dashboard port (Compose) |
| `NAVIPROBE_CORS_ORIGINS` | *(empty)* | comma-separated allowed cross-origin origins (blank = same-origin only) |
| `SCAN_REPO_PATH` | `./demo` | local repo mounted read-only at `/repos` for SAST (Compose) |
| `DB_ENABLED` | `true` | persist to SQLite |
| `DATABASE_URL` | `sqlite:////data/naviprobe.db` | SQLite path (`sqlite:///rel.db`, `sqlite:////abs.db`, or a bare path) |
| `MEMORY_ENABLED` | `false` | cross-scan vector memory |
| `MEMORY_BACKEND` | `sqlite_vec` | `sqlite_vec` \| `qdrant` |
| `QUEUE_ENABLED` | `false` | sharded, worker-based scans |
| `NAVIPROBE_LOG_DIR` | `/data/logs` | per-scan debug logs (on the data volume) |
| `LOG_LEVEL` | `INFO` | logging verbosity |

---

## 7. Data & backups

Everything persistent is one SQLite file inside the volume. To back it up:

```bash
docker run --rm -v naviprobe-data:/data -v "$PWD":/backup alpine \
  sh -c "cp /data/naviprobe.db /backup/naviprobe-backup.db"
```

To start fresh, remove the volume: `docker volume rm naviprobe-data`.

---

## Notes on scale

SQLite is single-writer. That is ideal for a developer workstation and for the
default single-container deployment. If you enable the job queue
(`QUEUE_ENABLED=true`), run the workers as multiple loops in **one** process
(`naviprobe worker --count N`) rather than as separate processes/containers
sharing the file. For multi-node, high-concurrency deployments, swap the store
for a networked database — the repository/pool interface was kept intact to make
that migration straightforward.
