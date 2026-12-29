# ProofguardV3

Static, non-executing security scanner for AI-generated Next.js + Supabase apps.

It reads source as text, builds structured facts (AST, import graph, route table, SQL model),
runs rule-based detectors for what text can prove, and (from v1.1) a fact-gated, verified LLM
detector for ownership checks. It never runs scanned code, never contacts deployed apps, and
never tests whether a found key works.

Design: [docs/SPEC-revised.md](docs/SPEC-revised.md)

## Status

Build steps 1-4 of 9: scaffold, stage contracts, check registry, redaction, CI, hardened
ingest (public GitHub repos only) and inventory (import graph, route table, env references,
replayed SQL migrations), and the first deterministic detectors: ENV-001, ENV-002, GIT-001,
RLS-001 and RLS-002. Other registry checks are reported as "not checked".

## Develop

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check . ; ruff format --check . ; mypy ; pytest
proofguard checks
proofguard ingest https://github.com/<owner>/<repo>
proofguard inventory https://github.com/<owner>/<repo>
proofguard detect https://github.com/<owner>/<repo>
```

## Layout

```
src/proofguard/
  ingest/      stage 1: hardened bare clone, vetted text files only, caps, skip log
  inventory/   stage 2: tree-sitter facts and migration replay (heuristic, see below)
  detectors/   stage 3a: deterministic checks; every snippet they emit is redacted
  models/      typed hand-offs between stages (snapshot, inventory, findings, report)
  registry/    checks.yaml: the closed vocabulary of checks, with fix text
  redact.py    secret redaction (raw secrets never reach reports, logs or prompts)
  cli.py       entry point
tests/
docs/SPEC-revised.md
```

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
