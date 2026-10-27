# Juice Shop Testing Guide

How to deploy OWASP Juice Shop and run NaviProbe against it — and which parts of
the tool it's actually the right target for.

> **Read this first — target split.** NaviProbe's deterministic taint tracer
> (`trace_data_flow`) parses source with Python's `ast` module, so it only
> produces automatic source→sink traces for **Python**. Juice Shop is
> Node.js/TypeScript, so on its source the tracer returns sink *hints* (not
> deterministic traces) and the injection agent must trace taint via
> read + `search_code_pattern`. That works, but it's LLM-driven and less
> reliable than on Python. Therefore:
>
> - **For SAST / full-pipeline validation, use the bundled Python demo app**
>   (`demo/vulnerable_app/app.py`) — it's what the AST tracer is built for and
>   has planted vulns. See `demo/run.sh`.
> - **Use Juice Shop for DAST** (the running app) — it's HTTP and
>   language-agnostic, and `scopes/example-scope.yaml` / `demo/scope.yaml` are
>   pre-configured for it.
> - Multi-language deterministic tracing (JS/TS, Java, Go, PHP via tree-sitter)
>   is on the roadmap; until it lands, treat Juice Shop SAST results as
>   LLM-assisted rather than tracer-backed.

---

## 1. Get the Juice Shop source code (LLM-assisted SAST)

Juice Shop is a deliberately vulnerable Node.js/Express application with 100+
security challenges. Scanning its **source** exercises the injection agent's
LLM-driven path (read + grep + sink hints) — useful for tuning prompts, but not
tracer-backed. For tracer-backed SAST, use the Python demo app instead (above).

```bash
# Clone the Juice Shop repo
git clone https://github.com/juice-shop/juice-shop.git ~/juice-shop
cd ~/juice-shop
git checkout v17.1.1    # pin to a known version for reproducible results

# Verify structure
ls -la
# Key files the agents should analyze:
#   server.ts, routes/, models/, data/, lib/, frontend/src/
```

The source tree is large (~2,000 files), so the agents will need the file list filtering to focus on relevant code.

---

## 2. Run NaviProbe SAST against Juice Shop

```bash
# Full scan — all agents, verbose output
naviprobe sast scan --repo ~/juice-shop -v --output juice-shop-findings.json

# Export SAST intel for future DAST testing
naviprobe sast scan --repo ~/juice-shop \
  --output juice-shop-findings.json \
  --export-intel juice-shop-intel.json \
  -v

# Single agent for focused testing
naviprobe sast scan --repo ~/juice-shop --agents injection_tracer -v
naviprobe sast scan --repo ~/juice-shop --agents secrets_scanner -v
naviprobe sast scan --repo ~/juice-shop --agents dependency_auditor -v

# With budget cap (Juice Shop is large, limit token spend)
naviprobe sast scan --repo ~/juice-shop --budget 200000 -v

# With DB persistence
naviprobe sast scan --repo ~/juice-shop --db --output juice-shop-findings.json -v
```

---

## 3. What to expect and validate

### Injection Tracer should find:

Juice Shop has these known injection vulnerabilities in its source:

| Vulnerability | File | What to look for |
|---|---|---|
| SQL Injection in search | `routes/search.ts` | User input in raw SQL query |
| SQL Injection in login | `routes/login.ts` | Sequelize raw query with string interpolation |
| NoSQL Injection | `routes/userSearch.ts` | MongoDB query with user input |
| XSS in product reviews | `routes/updateProductReviews.ts` | Unescaped user content |
| Path traversal | `routes/fileServer.ts` | User-controlled file path |
| SSRF | `routes/profileImageUrl.ts` | User-supplied URL fetched server-side |
| Command injection | Various | Look for exec/spawn with user input |

**Success criteria:** The injection tracer should find at least 5 of these with correct taint chains. If it finds fewer than 3, the prompts need tuning.

**False positive check:** It should NOT flag parameterized Sequelize queries (there are many safe ones in the codebase).

### Secrets Scanner should find:

| Secret | Location | Type |
|---|---|---|
| JWT secret | `lib/insecurity.ts` or config | Hardcoded signing key |
| Default admin credentials | `data/datacreator.ts` | Default passwords in seed data |
| Various API keys | Config files | Test/example keys |

**Success criteria:** At least 2 real secrets found. Should NOT flag placeholder values or test fixtures.

### Dependency Auditor should find:

```bash
# Juice Shop v17.x has many outdated dependencies
# The agent should parse package.json and flag:
#   - express (check version against known CVEs)
#   - jsonwebtoken (older versions have vulnerabilities)
#   - sequelize (check for SQL injection CVEs in older versions)
#   - sanitize-html (XSS bypass CVEs)
```

**Success criteria:** At least 3 vulnerable dependencies identified with CVE IDs.

---

## 4. Prompt tuning workflow

After running against Juice Shop, review the findings and tune the prompts:

```bash
# 1. Run the scan and save findings
naviprobe sast scan --repo ~/juice-shop -v --output findings.json 2>&1 | tee scan-log.txt

# 2. Review findings for:
#    - FALSE POSITIVES: findings that aren't real vulnerabilities
#    - FALSE NEGATIVES: known vulns that weren't found (compare to list above)
#    - QUALITY: are the taint chains correct? Are remediation suggestions useful?

# 3. Edit the prompts based on findings
#    File: naviprobe/sast/agents/prompts.py
#    Common tuning moves:
#    - Add specific file patterns to look for (e.g. "routes/*.ts")
#    - Add framework-specific guidance (Express, Sequelize, etc.)
#    - Refine what counts as "safe" (parameterized queries, ORM methods)
#    - Add examples of real taint chains from the findings

# 4. Re-run and compare
naviprobe sast scan --repo ~/juice-shop -v --output findings-v2.json
diff <(jq '.findings | length' findings.json) <(jq '.findings | length' findings-v2.json)
```

---

## 5. Also test against DVWA

DVWA (Damn Vulnerable Web Application) is PHP-based — tests language diversity.

```bash
git clone https://github.com/digininja/DVWA.git ~/dvwa

# Run SAST (the agents should handle PHP files too)
naviprobe sast scan --repo ~/dvwa -v --output dvwa-findings.json

# DVWA has SQL injection, XSS, command injection, file inclusion, CSRF
# in clearly labeled difficulty levels (low/medium/high/impossible)
# The agents should find the low/medium vulnerabilities at minimum
```

---

## 6. Running Juice Shop as a DAST target (future — weeks 5-6)

When DAST is built, use Docker Compose to run Juice Shop as a live target:

```bash
# Already in docker-compose.yml
docker compose up juice-shop -d

# Juice Shop will be at http://localhost:3001
# DAST agents will target this with the SAST intel package

# Run the full pipeline:
#   1. SAST scan → findings.json + intel.json
#   2. DAST scan → dast-findings.json (armed with intel.json)
#   3. Correlation → confirmed/sast_only/dast_only findings
```

---

## 7. AWS RDS setup for persistence

If you want findings persisted to RDS during testing:

```bash
# 1. Create an RDS Postgres instance (or use existing)
aws rds create-db-instance \
  --db-instance-identifier naviprobe-db \
  --db-instance-class db.t3.micro \
  --engine postgres \
  --engine-version 16.4 \
  --master-username naviprobe \
  --master-user-password <your-password> \
  --allocated-storage 20 \
  --publicly-accessible \
  --vpc-security-group-ids <sg-id>

# 2. Wait for it to be available
aws rds wait db-instance-available --db-instance-identifier naviprobe-db

# 3. Get the endpoint
aws rds describe-db-instances \
  --db-instance-identifier naviprobe-db \
  --query 'DBInstances[0].Endpoint.Address' --output text

# 4. Create the database
psql -h <rds-endpoint> -U naviprobe -c "CREATE DATABASE naviprobe;"

# 5. Update .env
# DATABASE_URL=postgresql://naviprobe:<password>@<rds-endpoint>:5432/naviprobe
# DB_USE_SSL=true
# DB_ENABLED=true

# 6. Run with persistence
naviprobe sast scan --repo ~/juice-shop --db -v --output findings.json
```

The schema auto-creates on first connection. Findings and engagement metadata persist across scans.
