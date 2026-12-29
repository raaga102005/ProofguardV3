# ProofguardV3

Static, non-executing security scanner for AI-generated Next.js + Supabase apps.

It reads source as text, builds structured facts (AST, import graph, route table, SQL model),
runs rule-based detectors for what text can prove, and (from v1.1) a fact-gated, verified LLM
detector for ownership checks. It never runs scanned code, never contacts deployed apps, and
never tests whether a found key works.

Design: [docs/SPEC-revised.md](docs/SPEC-revised.md)

## Status

Build steps 1-7 of 9 (the deterministic tool is usable): scaffold, stage contracts, check registry, redaction, CI, hardened
ingest (public GitHub repos only) and inventory (import graph, route table, env references,
replayed SQL migrations), and the first deterministic detectors: ENV-001, ENV-002, GIT-001,
RLS-001 and RLS-002, and a report with a verdict. Other registry checks are reported as
"not checked". The model-backed ownership check (AUTHZ-001) is optional and not yet measured
on real code.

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

Off by default. It sends the redacted source of selected routes, and the files they import,
to Anthropic (model `claude-opus-5-6`), which costs money and needs `ANTHROPIC_API_KEY` or an
`ant auth login` profile. That model requires 30-day data retention, and a declined request is
retried on a fallback model. Only secrets of known shapes are redacted.

A route is sent only if the facts show it could lack an ownership check. A claim becomes a
finding only if its quote is really at the cited place, and is reported at medium confidence
(it can WARN, never FAIL). A second call then
tries to disprove the claim; it can drop it only by pointing at real protection. At most 25 routes per scan. Data fetched inside page components is
not covered, only API routes and server actions.

## Benchmark v0

30 minimal pairs (15 ownership patterns, two record types each), one vulnerable and one safe.

```
python -m proofguard.bench.run                 # fact gate alone, free
python -m proofguard.bench.run --model --yes   # all conditions with Claude, costs money
```

| Condition | Recall (95%) | False alarms (95%) |
|---|---|---|
| Fact gate alone, no model | 100% | 7% (0-20%) |
| Model conditions | not run yet | not run yet |

Intervals are bootstrapped over patterns. **Read this with care:** the cases and the detector
have the same author (an AI model), so they share blind spots, and this is not evidence of
accuracy on real applications. Because the gate already filters most safe cases, the pairs
also say little about the model's own false alarms.
The first run scored 93% recall: an ownership check running after a write made the gate skip
the route. That was fixed using this benchmark, so the 100% is a regression check, not a
measurement. Ownership checks done inside a helper before a write are not credited, which
sends some safe routes to the model. Not included: third
party baselines (Gitleaks, Semgrep), significance tests, cases from other generators.

## Inventory limits

The route facts are heuristics over source text, not proofs. Helper calls are followed two
levels deep; ownership tracking recognises values derived from a known auth call; middleware and
auth wrappers make `auth` read as `unknown`. SQL applied through the Supabase dashboard is
invisible, and `DO` blocks that change security settings are reported as not analysed.

## Detector choices

- A public `select using (true)` policy is assumed intentional unless the table looks personal
  (an owner column such as `user_id`, or a name such as `profiles`).
- Secrets are recognised by known shapes; a random password hardcoded in source is not.
- Only the latest commit is scanned, so deleted secrets in git history are not found.
