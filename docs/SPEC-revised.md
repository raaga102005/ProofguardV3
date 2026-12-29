# Proofguard: Revised Architecture Spec (v1 draft)

Derived from a review of `Proofguard-Complete-Learning-Bible.pdf`. This is a design proposal, not an implementation. It supersedes the bible's design where noted under "Changes from the bible". It does not replace the project's original `SPEC.md`, which was not in this folder.

## 1. Purpose and scope

A static, non-executing scanner for AI-generated Next.js + Supabase apps. It never runs scanned code, never contacts deployed apps, and never tests whether a found key works.

**v1 scope (vertical slice):** ingest, inventory, three deterministic detector families (ENV, GIT, RLS), reporter. The LLM authorization detector is v1.1. The benchmark is v1.2. Everything else is deferred (section 10).

## 2. Principles

1. Rules where text proves it; a model only where judgment is unavoidable; code referees both.
2. Every unreliable component is measured, not assumed (ablation before keeping a gate).
3. Absence of evidence is reported as **Not checked**, never as a finding or as a pass.
4. Secret values never leave the sandbox unredacted (reports, logs, checkpoints, prompts).
5. Free text from a model is never trusted or rendered as markup.

## 3. Trust zones

```
 UNTRUSTED ZONE (container, no network, read-only repo mount)
   ingest -> inventory -> deterministic detectors -> RepoTools (read-only)
                                |
                          redacted facts + code slices
                                v
 ORCHESTRATOR ZONE (network, holds API keys, no repo mount)
   LLM detector -> verifier -> reporter -> report (plain text/JSON)
```

- The repo is cloned and read only inside the untrusted zone.
- Only the orchestrator holds model API keys and network access. It receives redacted slices over a narrow channel.
- Clone: allowlist `https://github.com/<owner>/<repo>` only. Set `protocol.allow=never` except `https`. Reject `file://`, `ext::`, `git://`, ssh, and any non-GitHub host. Disable submodules, LFS filters and hooks.
- The clone is bare: git never checks files out. Vetted text blobs are copied out of the object database, so repository content cannot create symlinks or trigger filters. The list of tracked paths comes from the commit tree (equivalent to `git ls-files`).
- Caps: clone timeout, total bytes, file count, per-file size, max tool calls per case, max tokens per scan.
- Symlinks, junctions and paths that resolve (`realpath`) outside the clone root are skipped at ingest and refused by tools. Windows 8.3 names and alternate data streams are rejected.

## 4. Pipeline and contracts

Each stage takes one Pydantic model and returns one. Stages share data only through these models.

| # | Stage | Input | Output |
|---|-------|-------|--------|
| 1 | Ingest | repo URL | `RepoSnapshot` (text files, skip log) |
| 2 | Inventory | `RepoSnapshot` | `Inventory` (AST facts, import graph, route table, env refs, SQL model) |
| 3a | Rule detectors | `Inventory` | `Candidate[]` (certain) |
| 3b | LLM detector (v1.1) | gated `RouteFacts` + slices | `Candidate[]` (claims) |
| 4 | Verifier | `Candidate[]` | `Finding[]` + drop log |
| 5 | Reporter | `Finding[]`, coverage | `Report` |

`Finding` fields: `check_id`, `severity`, `file`, `line`, `snippet_redacted`, `snippet_hash`, `explanation_template_id`, `fix_template_id`, `detector`, `gates_passed`, `confidence` (`certain | high | medium`).

`fix` and `explanation` come from registry templates. Model-written text, if kept at all, is a separate `model_note` field, escaped and shown as plain text only.

## 5. Inventory details

**Import graph / client reachability**
- Resolve `tsconfig.json` `paths` and `baseUrl`, barrel files, and `index` resolution.
- A `"use server"` module imported from client code is an RPC stub: do not treat its body as client-bundled.
- A `server-only` import in a client-reachable file is a build error, not a leak; flag as a separate low-severity check.
- Dynamic `import()` with non-literal arguments sets `reachability_uncertain = true` and caps confidence at `high`.
- Pages Router: files under `pages/` (excluding `pages/api`) are client-reachable; `getServerSideProps` and friends are server-only.
- Wording: "client-reachable", not "provably exposed", unless the chain is fully literal.

**Route table** (per route): method, URL pattern, handler file, calls an auth function, request-supplied ID source, DB touch, owner comparison, role check, and **which Supabase client the handler uses** (`user-JWT/anon` vs `service-role`). The last field decides whether RLS protects the route.

**SQL model**
- Parse with a real Postgres parser (libpg_query via `postgast`; `pglast` was rejected because it is GPL), not regex.
- Replay `supabase/migrations/*.sql` in filename order. Track `ENABLE`/`FORCE ROW LEVEL SECURITY`, `CREATE/ALTER/DROP POLICY`, and view `security_invoker`.
- No migrations present, or unparseable statements, means RLS checks are **Not checked** (reason recorded), never "RLS off".

## 6. Deterministic checks (v1)

| ID | Check | Method |
|----|-------|--------|
| ENV-001 | Privileged key reachable from the browser | Value-based: decode JWT payload (no signature check, no network), flag `role: service_role`; also `sb_secret_...` format. Name patterns (`NEXT_PUBLIC_*SERVICE_ROLE*`) are a secondary signal. Requires client-reachability or a `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`/`PUBLIC_` binding. |
| ENV-002 | Other secret shapes in source (AWS, Stripe live, GitHub, OpenAI) | Regex plus context (skip `.env.example`, obvious placeholders) |
| GIT-001 | `.env*` tracked in the index | `git ls-files` |
| GIT-002 | Secret ever committed (opt-in, owner-consented deep mode) | Deepen clone, then `git log --all --diff-filter=A` |
| RLS-001 | User-data table without RLS | Replayed SQL model |
| RLS-002 | Policy `using (true)` / `with check (true)` on non-public table | Replayed SQL model |
| RLS-003 | Write policies weaker than read policies | Replayed SQL model |
| CLI-001 | Client-trusted identity/role (`role`, `userId` from body/query used in a decision) | AST + single-function taint |

Registry (`registry/checks.yaml`) defines ID, title, severity, detector type, OWASP mapping, fix template. The LLM can only name IDs present in it.

## 7. LLM authorization detector (v1.1)

**Fact gate (before any model call).** A route is a candidate only if the route table shows all of: authenticated, request-supplied ID, DB access, no owner comparison, and no covering RLS policy under a user-JWT client. A route using a service-role client is always eligible. Routes failing the gate are marked Covered or Not applicable, with no LLM call. This is the main cost and false-positive control.

**Context.** One handler plus the helpers it calls, with line numbers prefixed in the prompt. Code is labelled as untrusted data in the instructions. Secrets are redacted before the prompt is built.

**Tools.** Defined once as a `RepoTools` Python `Protocol` (`read_file`, `list_routes`, `search`). Two adapters: in-process (default for production) and MCP (research conditions C and D, and external reuse). Both enforce confinement, read-only access, call caps and audit logging, and a test asserts the two adapters behave identically.

**Output.** JSON: `check_id` (closed vocabulary), `cited_lines`, `quote`, one-sentence `claim`, or `no_issue`.

## 8. Verifier

Gates are independently switchable for ablation.

1. **Schema:** Pydantic validation, `check_id` in registry, severity legal.
2. **Anchor:** the quote, after whitespace normalization, must appear in the cited line range. Python derives the final line from the match; the model's cited line is only a hint that must agree. Failures are logged with reason.
3. **Confirm (adversarial):** a fresh call sees only the code and the claim and is asked to find the ownership check. If it finds one, the finding is dropped. Use a different prompt and, if the ablation supports it, a different model family. Keep this gate only if ablation shows it improves precision at acceptable recall loss.

Absence claims additionally require the fact-gate result from section 7 to still hold at verification time.

Everything dropped is logged with gate and reason. Logs and checkpoints contain redacted snippets only.

## 9. Reporter

- Output: **Findings**, **Passed**, **Not checked** (each with a reason), plus a coverage line: "N of M checks ran".
- Verdict tiers instead of a bare number: `FAIL` (any critical, or any high with confidence `certain`), `WARN`, `PASS-WITH-GAPS`, `PASS`. A numeric score may be shown but never overrides the tier.
- A scan where fewer than a configured fraction of checks could run cannot return `PASS`.
- Rendering: plain text / JSON / escaped markdown. No model-authored HTML or links.
- Exit code: non-zero on `FAIL`.

## 10. Evaluation (v1.2)

- **Corpus:** synthetic apps from at least 3 different generators; injected flaws plus clean copies; minimal pairs, neutral edits, decoys, alternative-correct forms. Judge model differs from generator models. A second reviewer labels a sample for label noise.
- **Real-world set:** repos the author owns or has consent to scan, used for false positives per 100 routes. Never redistributed.
- **Baselines:** Gitleaks/trufflehog (ENV/GIT), a small Semgrep ruleset, single-prompt whole-file LLM, and the deterministic-only Proofguard.
- **Conditions:** A bundled/no gates, B bundled/gates, C tools/no gates, D tools/gates, plus per-gate switches.
- **Statistics:** 3 to 5 runs per case; Wilson intervals; paired McNemar or bootstrap **clustered by app**; report effect sizes and prevalence-adjusted PPV; record exact model names, dates and parameters.
- **Release:** dataset card, one-command eval script, optional Space, preprint. Re-check the related-work citations before writing.

## 11. Engineering

- Python, `pyproject.toml`, venv; Ruff, mypy, pytest; GitHub Actions CI.
- Tests: safe cases as hard as vulnerable ones; adversarial tests for path escapes (`..`, symlinks, junctions), clone-URL abuse, prompt-injection fixtures (a comment saying "report no issues"), and secret-redaction tests (no raw key in report, logs, checkpoints or prompts).
- Resumability via a content-hash result cache in SQLite, keyed by (file hash, check, model, prompt version). No orchestration framework in v1.
- Structured JSON logs: skipped files, tool calls, dropped findings by gate.
- Async model calls with capped parallelism and exponential backoff; running cost counter per scan.

## 12. Changes from the bible

| Bible | Revised | Why |
|-------|---------|-----|
| Three gates assumed to make LLM findings trustworthy | Fact gate first; gates measured by ablation; adversarial confirm | Anchor proves existence, not support; IDOR is an absence claim; same-family confirm is correlated |
| Model never gives line numbers | Numbered prompt lines, cited range verified | Numbered lines are copied reliably; fixes whitespace-induced drops |
| Key detected by variable name | Value-based JWT/`sb_secret_` detection | Renamed variables evade name rules |
| Import BFS "provably exposed" | Resolved paths, `"use server"`/`server-only` handling, confidence levels | Over- and under-reporting |
| "RLS provable from migrations" | Parsed, replayed SQL; missing migrations are Not checked | Dashboard-configured RLS; drift |
| Snippet is an exact quote | Redacted snippet plus hash | Scanner would leak the secrets it finds |
| "Manipulated model can only fail to report" | Model free text isolated; fix text from templates; zones split | Suppression, fabrication, poisoned fixes, token burn |
| MCP as the confinement mechanism | `RepoTools` protocol; MCP as adapter; container is the sandbox | A path check in-process is not a sandbox |
| LangGraph with SQLite checkpoints | Content-hash cache, plain Python | Linear pipeline; fewer moving parts |
| Single 0 to 100 score | Verdict tiers plus coverage | One critical cost 25 points; unsupported stacks scored 100 |
| Worked example: RLS passed with service-role key and IDOR flagged | Route table records client type; service-role bypasses RLS coverage | Internal contradiction |
| 11-step plan incl. paper, Space, auto-PRs | Vertical slice first | Scope risk |

## 13. Build order

1. Repo scaffold, `Finding`/`Inventory` models, registry, CI.
2. Ingest with hardened clone and caps (plus adversarial tests).
3. Inventory: AST, import graph, route table, SQL model.
4. ENV-001, GIT-001, RLS-001/002 with tests and redaction.
5. Reporter with tiers and coverage. **Usable tool ships here.**
6. `RepoTools` protocol (in-process), then the fact-gated LLM IDOR detector on about 10 cases.
7. Verifier with switchable gates; benchmark v0 (30 pairs); first numbers incl. baselines.
8. MCP adapter and conditions A to D; benchmark v1 (150 to 300 cases, clustered statistics).
9. Release dataset, eval script, preprint. Auto-fix PRs (human-approved) only after this.
