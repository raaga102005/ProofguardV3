# ProofguardV3

Static, non-executing security scanner for AI-generated Next.js + Supabase apps.

It reads source as text, builds structured facts (AST, import graph, route table, SQL model),
runs rule-based detectors for what text can prove, and (from v1.1) a fact-gated, verified LLM
detector for ownership checks. It never runs scanned code, never contacts deployed apps, and
never tests whether a found key works.

Design: [docs/SPEC-revised.md](docs/SPEC-revised.md)

## Status

Build steps 1-2 of 9: scaffold, stage contracts, check registry, redaction, CI, and hardened
ingest (public GitHub repos only). No vulnerability detection yet.

## Develop

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check . ; ruff format --check . ; mypy ; pytest
proofguard checks
proofguard ingest https://github.com/<owner>/<repo>
```

## Layout

```
src/proofguard/
  ingest/      stage 1: hardened bare clone, vetted text files only, caps, skip log
  models/      typed hand-offs between stages (snapshot, inventory, findings, report)
  registry/    checks.yaml: the closed vocabulary of checks, with fix text
  redact.py    secret redaction (raw secrets never reach reports, logs or prompts)
  cli.py       entry point
tests/
docs/SPEC-revised.md
```
