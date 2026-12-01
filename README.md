# NaviProbe

**AI-powered adversarial security testing platform.**

> ⚠️ **Authorized use only.** NaviProbe actively probes and exploits the targets
> you point it at. Only scan systems you **own or have explicit written
> authorization to test**. The scope file for each scan is your authorization
> record — list only hosts you are permitted to test. Scanning systems without
> authorization is illegal in most jurisdictions and is solely your
> responsibility as the operator. Run it locally against your own internal or
> staging systems; see [DEPLOYMENT.md](DEPLOYMENT.md) → *Choosing a target mode*.

---

## Get the code and open it in your editor

### Prerequisites

| Tool | Why | Get it |
|---|---|---|
| Git | clone the repo | <https://git-scm.com/downloads> (preinstalled on macOS/Linux) |
| Docker Desktop (or Docker Engine + Compose v2) | run NaviProbe | <https://www.docker.com/products/docker-desktop> |
| An LLM API key | the agents call the model | Anthropic or OpenAI console |
| *Optional:* Python 3.11+ | only for running without Docker | <https://www.python.org/downloads> |

Check they're installed:

```bash
git --version
docker --version && docker compose version
```

### 1. Download from GitHub

Pick one:

**Terminal (any OS)**

```bash
git clone https://github.com/nitinadmin/Naviprobe_Scanner.git
cd Naviprobe_Scanner
```

**VS Code (no terminal needed)**

1. Open VS Code → `Cmd+Shift+P` (macOS) / `Ctrl+Shift+P` (Windows/Linux).
2. Run **Git: Clone** and paste `https://github.com/nitinadmin/Naviprobe_Scanner.git`.
3. Choose a folder, then click **Open** when VS Code asks.

**ZIP download (no Git)**

On the GitHub page click **Code → Download ZIP**, unzip it, and open the
folder. You won't be able to `git pull` updates this way.

> If the repository is private, GitHub asks you to sign in. VS Code handles this
> through its **Accounts** menu (bottom-left); from a terminal, use the
> [GitHub CLI](https://cli.github.com) (`gh auth login`) or a personal access
> token in place of your password.

### 2. Open the project

**VS Code:** **File → Open Folder…** and select `Naviprobe_Scanner`, or from a
terminal run `code Naviprobe_Scanner`. (If `code` isn't found, run
**Shell Command: Install 'code' command in PATH** from the Command Palette.)

When VS Code asks *"Do you trust the authors of the files in this folder?"*,
choose **Yes** so the terminal and extensions work.

Recommended extensions (Extensions panel, `Cmd/Ctrl+Shift+X`):

- **Docker** (`ms-azuretools.vscode-docker`): start/stop containers, view logs, open a shell inside the container.
- **Python** (`ms-python.python`): only needed if you run without Docker.
- **YAML** (`redhat.vscode-yaml`): helps with editing scope files in `scopes/`.

**Other editors:** the steps don't depend on the editor. Open the cloned
folder, then run every command below in the editor's built-in terminal:

| Editor | Open the folder | Built-in terminal |
|---|---|---|
| Cursor / Windsurf / VSCodium (VS Code-based) | same as VS Code; the same extensions work | `` Ctrl+` `` |
| PyCharm / IntelliJ | **File → Open** (or **Get from VCS** on the welcome screen to clone) | **View → Tool Windows → Terminal** |
| Zed / Sublime / Vim / any other | open the folder | use a separate terminal in the project folder |

AI coding assistants (Claude Code, Copilot, Cursor, etc.) work on the folder
like any other project. Opening the repo in one is all the setup they need.

### 3. Configure your key

```bash
cp .env.example .env
```

Open `.env` in the editor and set:

```ini
ANTHROPIC_API_KEY=sk-ant-...            # or OPENAI_API_KEY with LLM_PROVIDER=openai
NAVIPROBE_API_TOKEN=<paste a random value>
```

Generate the token with `openssl rand -hex 32` (macOS/Linux/Git Bash), or
use any long random string. `.env` is git-ignored, so your key is never
committed.

### 4. Run it

In the editor's terminal, from the project folder:

```bash
docker compose up -d --build       # first run builds the image (a few minutes)
docker compose ps                  # STATUS should become "healthy"
```

Open <http://localhost:8000> and paste your `NAVIPROBE_API_TOKEN` when the
dashboard asks for it.

NaviProbe generated a random token when the container started and printed it to the logs. The container is running now, so you can read it with:


docker compose logs naviprobe | grep "API token"

Useful follow-ups:

```bash
docker compose logs -f naviprobe                  # watch the logs
docker compose --profile demo up -d               # also start the vulnerable demo app on :3001
docker compose exec naviprobe naviprobe --help    # run the CLI inside the container
docker compose down                               # stop (scan data stays in the volume)
```

To scan your own code with SAST, set `SCAN_REPO_PATH=/path/to/your/repo` in `.env`
and run `docker compose up -d` again. The repo is mounted read-only at `/repos`.

In VS Code you can also do all of this from the **Docker** sidebar: right-click
`docker-compose.yml` → **Compose Up**, and right-click the running container
for **View Logs** or **Attach Shell**.

### 5. Get updates

```bash
git pull
docker compose up -d --build
```

### Troubleshooting

| Symptom | Fix |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker Desktop and wait until it says *running*. |
| `port is already allocated` | Set `NAVIPROBE_PORT=8001` in `.env` and open <http://localhost:8001>. |
| Dashboard returns 401 / asks for a token again | The token you pasted doesn't match `NAVIPROBE_API_TOKEN`. If you left it blank, find the generated token with `docker compose logs naviprobe`. |
| Health says `"llm_configured": false` | `ANTHROPIC_API_KEY` is empty. Fix `.env` and run `docker compose up -d`, or add the key from the dashboard. |
| DAST can't reach an app on your machine | Use `http://host.docker.internal:<port>` as the target, not `localhost`, and list that host in your scope file. |
| Apple Silicon build is slow | This is normal on the first build; later builds use the cache. |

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
  -H "Authorization: Bearer $NAVIPROBE_API_TOKEN" \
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
# 1. Clone and install into a virtualenv
git clone https://github.com/nitinadmin/Naviprobe_Scanner.git
cd Naviprobe_Scanner
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
# VS Code: Cmd/Ctrl+Shift+P → "Python: Select Interpreter" → pick .venv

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
