# NaviProbe Internal Demo Script

**Duration**: 12-15 minutes
**Setup time**: 2 minutes (start demo app + open two terminal tabs)
**Audience**: Investors, prospects, internal team

---

## Before the demo

Open three terminal tabs:

- **Tab 1**: Demo app — `cd demo && ./run.sh`
- **Tab 2**: Scanner commands (this is where you'll type)
- **Tab 3**: Dashboard — `naviprobe api` (open http://localhost:8000 in browser)

Verify the demo app is running:
```bash
curl -s http://localhost:3001/api/users/search?q=admin | head -20
```

---

## Act 1: The problem (2 min)

> "Let me show you a typical backend API — it's a FastAPI app with user search,
> login, a ping tool, file reader, and feedback system."

Show `demo/vulnerable_app/app.py` briefly. Point to lines 79, 101, 122 — the string interpolation into SQL queries and shell commands.

> "A developer wrote this. It passed code review. It's in production.
> Traditional SAST tools would flag the hardcoded AWS key on line 29 —
> that's easy. But the SQL injection on line 79? The command injection
> on line 122? Those need data flow analysis. Most tools miss them."

---

## Act 2: SAST — reading the code like an attacker (3 min)

```bash
naviprobe sast scan --repo ./demo/vulnerable_app --export-intel intel.json -v
```

While it runs, narrate:

> "NaviProbe's injection tracer doesn't just pattern-match. It traces data flow:
> where does user input enter? What functions does it pass through?
> Where does it land — a SQL query? A shell command? An HTML template?"

When findings appear:

> "It found the SQL injection AND mapped the taint chain:
> the parameter `q` comes from the query string, flows through the
> search_users function, and lands in a raw SQL interpolation.
> It even suggests payloads DAST should try: `' OR 1=1--`"

> "And it exported an intel package — a structured attack plan —
> that tells the DAST scanner exactly which endpoints to hit,
> which parameters to inject, and what payloads to use."

Pause. Let this sink in.

---

## Act 3: DAST — exploiting for real (4 min)

```bash
naviprobe dast scan --target http://localhost:3001 --scope demo/scope.yaml --intel intel.json -v
```

While it runs, explain the scope:

> "The scope file is the safety boundary. It says: you can only hit localhost
> on port 3001, no destructive writes, max 20 requests per second.
> Every HTTP request the agents make is validated against this scope.
> A request to an out-of-scope host gets blocked and logged."

As the kill chain runs:

> "The recon agent verifies each endpoint from the SAST intel is reachable.
> Then the application agent follows the attack plan — it knows which
> parameter to inject, what sink it hits, and what to look for in the response."

When exploits confirm:

> "There — the SQL injection on /api/users/search is confirmed.
> The agent sent `' OR 1=1--` in the q parameter and got back all three
> users instead of zero. That's not a theoretical vulnerability anymore —
> it's a proven exploit with a curl command the dev team can paste."

---

## Act 4: The correlation view (2 min)

Switch to the browser dashboard at http://localhost:8000

> "This is where it comes together."

Click the **Correlations** tab.

> "On the left: what SAST found in the code — the tainted parameter,
> the file, the line number. On the right: what DAST proved at runtime —
> the exploit payload, the response, the evidence. Connected by an arrow."

> "This is the gap we close. Traditional tools give you either code analysis
> OR runtime testing. NaviProbe does both and links them. A developer sees
> the vulnerable line AND the proof it's exploitable. No false positive debate."

Click a pair to open the finding detail:

> "Every finding includes the AI's reasoning trace — you can see exactly
> how it decided this was a vulnerability. Plus a curl command to reproduce
> and specific remediation: use parameterized queries instead of string
> interpolation."

---

## Act 5: Against your code (1 min)

> "That was our demo app. But the real question is: what does NaviProbe
> find in YOUR code?"

```bash
naviprobe sast scan --repo ~/path/to/their/repo -v
```

> "Point it at any codebase. It handles Python, JavaScript, TypeScript,
> Java. The agents adapt their analysis to the framework — Flask, Django,
> Express, Spring."

---

## Closing (1 min)

> "Three things make NaviProbe different:
>
> First — the AI traces data flow, not just patterns. It follows user input
> through function calls and library boundaries into dangerous sinks.
>
> Second — SAST arms DAST. The findings from code analysis become a
> targeted attack plan. The DAST scanner doesn't spray and pray — it
> knows exactly where to inject and what to look for.
>
> Third — every finding is reproducible. Curl commands, response excerpts,
> taint chains. No 'potential vulnerability' — it's 'here's the exploit,
> here's the proof, here's the fix.'"

---

## FAQ responses

**"How is this different from Snyk / Semgrep / SonarQube?"**
> Those are rule-based SAST. They match patterns. NaviProbe's agents reason
> about data flow — they can follow a tainted parameter through three
> function calls into a query builder. And they don't just find — they prove
> exploitability by actually attacking the running app.

**"What about false positives?"**
> The SAST→DAST pipeline is our answer to false positives. SAST finds the
> vulnerability in code, DAST confirms it's exploitable at runtime. A finding
> that appears in both has near-zero false positive rate.

**"What LLMs does it use?"**
> Claude by default, but it's model-agnostic — supports OpenAI and local
> models via Ollama. The architecture is provider-independent.

**"Is it safe? Could it damage a production system?"**
> The scope file is the hard boundary. Every request is validated before it
> fires. You control the hosts, ports, methods, rate limits, and exploitation
> level. Level 1 is detection only — no actual exploitation. We recommend
> testing against staging environments.

**"What languages does it support?"**
> Python (best support — has taint tracing), JavaScript/TypeScript, Java.
> The agent architecture means adding a language is a prompt change, not
> a parser rewrite.
