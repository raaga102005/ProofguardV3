# ProofguardV3

Static, non-executing security scanner for AI-generated Next.js + Supabase apps.

It reads source as text, builds structured facts (AST, import graph, route table, SQL model),
runs rule-based detectors for what text can prove, and (from v1.1) a fact-gated, verified LLM
detector for ownership checks. It never runs scanned code, never contacts deployed apps, and
never tests whether a found key works.

Design: [docs/SPEC-revised.md](docs/SPEC-revised.md)

## Status

Build steps 1-8 of 9 (the deterministic tool is usable): scaffold, stage contracts, check registry, redaction, CI, hardened
ingest (public GitHub repos only) and inventory (import graph, route table, env references,
replayed SQL migrations), all eight deterministic checks, and a report with a verdict. The
model-backed ownership check (AUTHZ-001) is optional, measured on generated cases only.
PROMPT-001 is listed in the registry but not built.

| Check | What it finds |
|---|---|
| ENV-001, ENV-002 | A privileged key that reaches the browser; a secret in source |
| GIT-001, GIT-002 | An env file with secrets committed; a secret removed but still in history (`--history`) |
| RLS-001, RLS-002, RLS-003 | Row-level security off; a policy matching every row; writes weaker than reads |
| CLI-001 | A handler that believes a role or user id sent by the client |

## Develop

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check . ; ruff format --check . ; mypy ; pytest
proofguard checks
proofguard ingest https://github.com/<owner>/<repo>
proofguard inventory https://github.com/<owner>/<repo>
proofguard scan https://github.com/<owner>/<repo> --format markdown --output report.md
proofguard scan https://github.com/<owner>/<repo> --history   # your own or authorised repos
```

## Layout

```
src/proofguard/
  ingest/      stage 1: hardened bare clone, vetted text files only, caps, skip log
  inventory/   stage 2: tree-sitter facts and migration replay (heuristic, see below)
  detectors/   stage 3a: deterministic checks; every snippet they emit is redacted
  llm/         stage 3b: fact-gated ownership review (`--llm`)
  report/      stage 5: verdict, coverage, text/JSON/Markdown output
  scan.py      the whole pipeline
  models/      typed hand-offs between stages (snapshot, inventory, findings, report)
  registry/    checks.yaml: the closed vocabulary of checks, with fix text
  redact.py    secret redaction (raw secrets never reach reports, logs or prompts)
  cli.py       entry point
tests/
docs/SPEC-revised.md
```

## Verdicts

| Verdict | Meaning | Exit code |
|---|---|---|
| FAIL | a critical finding, or a high finding proven with certainty | 1 |
| WARN | other findings | 0 |
| PASS-WITH-GAPS | no findings, but some checks did not fully run | 0 |
| PASS | no findings and every check ran | 0 |

Exit code 2 means the scan could not run. While some registry checks are unbuilt, PASS is not
reachable. There is deliberately no numeric score.

## The ownership check (`scan --llm`)

Off by default. It sends the redacted source of selected routes, and the files they import, to
a model provider. Only secrets of known shapes are redacted.

| Flag | Model | Needs | Note |
|---|---|---|---|
| `--llm` or `--llm gemini` | `gemini-3.5-flash-lite` (override: `PROOFGUARD_GEMINI_MODEL`) | `GEMINI_API_KEY` | On the free tier Google may train on what is sent, and human reviewers may read it |
| `--llm claude` | `claude-opus-5-6` | `ANTHROPIC_API_KEY` or `ant auth login` | Costs money; 30-day data retention; a declined request is retried on a fallback model |

A route is sent only if the facts show it could lack an ownership check. A claim becomes a
finding only if its quote is really at the cited place, and is reported at medium confidence
(it can WARN, never FAIL). A second call then
tries to disprove the claim; it can drop it only by pointing at real protection. At most 25 routes per scan. Data fetched inside page components is
not covered, only API routes and server actions.

## Benchmark v1

150 cases: 25 ownership patterns, each written for three record types, one vulnerable and one
safe. The first 15 patterns (90 cases) are the ones the fact gate was tuned on; the other 10
(60 cases) had not been run when the gate was last changed.

```
python -m proofguard.bench.run                 # fact gate alone, free
python -m proofguard.bench.run --model --no-tools --output benchmark/results/model-gemini.json
python -m proofguard.bench.run --model --provider claude --yes   # all conditions, costs money
```

Run of 29 December 2026 to 1 January 2027 with `gemini-3.5-flash-lite`, once per case
([raw outcomes](benchmark/results/model-gemini.json)). Recall / false alarms:

| Condition | Tuned-on (90) | New (60) | All (150) |
|---|---|---|---|
| Fact gate alone, no model | 100% / 7% | 80% / 20% | 92% / 12% |
| Gate, then model | 100% / 0% | 80% / 0% | 92% / 0% |
| Gate, model, anchor | 100% / 0% | 80% / 0% | 92% / 0% |
| Gate, model, anchor, confirm | 100% / 0% | 80% / 0% | 92% / 0% |
| Whole-file baseline (no gate, sees every file) | 100% / 2% | 100% / 0% | 100% / 1% |

What this shows:

- The model removed every false alarm of the gate.
- **The whole-file baseline did better than the pipeline on recall.** The gate never sends the
  two patterns it misses, so no model or verification step can recover them.
- The anchor and confirm steps changed no answer: the model made no wrong claim to filter out.
- The baseline was given the whole of each tiny app. That does not carry over to a real
  repository, and this run does not show how either approach does there.

The tool-reading conditions and the Claude models have **not been run**.

Intervals are bootstrapped over patterns, so they are wide: three record types do not make a
pattern three independent observations. Cases and detector have the same author (an AI model),
so even the new patterns are not independent evidence, and none of this measures real
applications. Not done from the plan: apps from three different generators, a second labeller,
third-party baselines (Gitleaks, Semgrep), a real-world false-positive set.

**Known gate misses:** a check that only runs for some requests, and a comparison whose result
is ignored, both make the gate skip the route. **Known false alarms:** administrator checks,
verified webhooks and auth wrappers are sent to the model although the facts alone cannot
clear them.

## Repo tools over MCP

`python -m proofguard.llm.mcp_tools https://github.com/<owner>/<repo>` (needs the `mcp` extra)
serves `read_file`, `list_routes` and `search` over stdio, with the same confinement,
redaction and call limits the scanner uses. What it returns is untrusted repository content.

## Inventory limits

The route facts are heuristics over source text, not proofs. Helper calls are followed two
levels deep; ownership tracking recognises values derived from a known auth call; middleware and
auth wrappers make `auth` read as `unknown`. SQL applied through the Supabase dashboard is
invisible, and `DO` blocks that change security settings are reported as not analysed.

## Detector choices

- A public `select using (true)` policy is assumed intentional unless the table looks personal
  (an owner column such as `user_id`, or a name such as `profiles`).
- Secrets are recognised by known shapes; a random password hardcoded in source is not.
- Without `--history` only the latest commit is scanned. With it, past versions of env and key
  files are searched; a secret once pasted into ordinary source and later removed is not found.
- CLI-001 looks inside one handler only. A call such as `requireAdmin()` or a signature check
  is taken at its word.
- RLS-003 does not judge a policy that calls a database function; the check is then reported as
  not fully run.
