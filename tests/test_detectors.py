"""Safe cases are tested as hard as vulnerable ones: a noisy scanner gets ignored.

Fake secrets are assembled at run time so this file contains none.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from proofguard.detectors import Detection, run_detectors, to_findings
from proofguard.detectors.secrets import find_secrets, redact_line
from proofguard.ingest import IngestResult
from proofguard.inventory import load_texts
from proofguard.models import Finding, RepoSnapshot
from proofguard.registry import load_registry
from tests.test_inventory import make


def jwt(role: str, issuer: str = "supabase") -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256'})}.{part({'iss': issuer, 'role': role})}.{'sIgN4tUre' * 4}"


SERVICE = jwt("service_role")
ANON = jwt("anon")
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def scan(tmp_path: Path, files: dict[str, str]) -> tuple[Detection, list[Finding]]:
    inventory = make(tmp_path, files)
    snapshot = RepoSnapshot.model_validate(
        {
            "repo_url": "https://github.com/o/r",
            "files": [{"path": p, "size": 0, "sha256": "0" * 64} for p in files],
        }
    )
    texts = load_texts(IngestResult(snapshot=snapshot, root=tmp_path))
    registry = load_registry()
    detection = run_detectors(inventory, texts, registry)
    return detection, to_findings(detection, registry)


def ids(findings: list[Finding]) -> list[str]:
    return sorted(f.check_id for f in findings)


def passed(detection: Detection) -> set[str]:
    return {p.check_id for p in detection.passed}


def skipped(detection: Detection) -> set[str]:
    return {n.check_id for n in detection.not_checked}


CLIENT = '"use client"\nimport "../lib/db"\n'


def test_service_key_in_client_code_is_found_by_value(tmp_path: Path) -> None:
    _, findings = scan(
        tmp_path, {"app/page.tsx": CLIENT, "lib/db.ts": f'export const k = "{SERVICE}"\n'}
    )
    assert ids(findings) == ["ENV-001"]
    assert findings[0].confidence == "certain"
    assert (findings[0].file, findings[0].line) == ("lib/db.ts", 1)


def test_renamed_public_variable_is_still_caught_by_value(tmp_path: Path) -> None:
    _, findings = scan(tmp_path, {".env.local": f"NEXT_PUBLIC_SB_KEY={SERVICE}\n"})
    assert "ENV-001" in ids(findings)


def test_privileged_public_name_in_client_code(tmp_path: Path) -> None:
    code = "export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n"
    _, findings = scan(tmp_path, {"app/page.tsx": CLIENT, "lib/db.ts": code})
    assert ids(findings) == ["ENV-001"]
    assert findings[0].confidence == "high"


def test_anon_key_and_server_side_service_key_are_fine(tmp_path: Path) -> None:
    detection, findings = scan(
        tmp_path,
        {
            "app/page.tsx": CLIENT,
            "lib/db.ts": f'export const k = "{ANON}"\n'
            "export const u = process.env.NEXT_PUBLIC_SUPABASE_URL\n",
            "lib/admin.ts": "export const k = process.env.SUPABASE_SERVICE_ROLE_KEY\n",
            ".env.example": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=your-key-here\n",
        },
    )
    assert findings == []
    assert {"ENV-001", "ENV-002", "GIT-001"} <= passed(detection)


def test_hardcoded_secrets_in_server_code(tmp_path: Path) -> None:
    _, findings = scan(
        tmp_path, {"lib/pay.ts": f'new Stripe("{STRIPE}")\nconst admin = "{SERVICE}"\n'}
    )
    assert ids(findings) == ["ENV-002", "ENV-002"]


def test_placeholders_and_demo_keys_are_ignored() -> None:
    demo = jwt("service_role", "supabase-demo")
    text = f"a = 'sk_live_{'x' * 24}'\nb = 'AKIA{'X' * 16}'\nc = '{demo}'\n"
    assert find_secrets(text) == []


def test_no_output_ever_contains_a_secret(tmp_path: Path) -> None:
    password = "Zq9!hunter2-prod"  # noqa: S105
    detection, findings = scan(
        tmp_path,
        {
            "app/page.tsx": CLIENT,
            "lib/db.ts": f'const k = "{SERVICE}"; const s = "{STRIPE}"\n',
            ".env": f"DB_PASSWORD={password}\nSTRIPE_SECRET_KEY={STRIPE}\n",
        },
    )
    assert findings
    output = " ".join(f.model_dump_json() for f in findings) + repr(detection)
    for secret in (SERVICE, STRIPE, password):
        assert secret not in output
        middle = len(secret) // 2
        assert secret[middle - 3 : middle + 3] not in output


def test_unrecognised_literal_on_a_reported_line_is_masked() -> None:
    assert "abcDEF123456abcDEF123456" not in redact_line('k = "abcDEF123456abcDEF123456"')


def test_tracked_env_file_with_secrets(tmp_path: Path) -> None:
    _, findings = scan(tmp_path, {".env.production": "A=1\nAPI_TOKEN=9f8a7b6c5d4e\n"})
    assert ids(findings) == ["GIT-001"]
    assert (findings[0].line, findings[0].snippet_redacted) == (2, "API_TOKEN=[REDACTED]")


def test_tracked_env_file_with_only_public_config_is_not_flagged(tmp_path: Path) -> None:
    detection, findings = scan(
        tmp_path,
        {
            ".env": f"NEXT_PUBLIC_SUPABASE_ANON_KEY={ANON}\nPORT=3000\n"
            "DATABASE_URL=postgresql://postgres:postgres@localhost:5432/db\n"
            "API_SECRET=\n"
        },
    )
    assert findings == []
    assert "GIT-001" in passed(detection)


def migrations(sql: str) -> dict[str, str]:
    return {"supabase/migrations/001.sql": sql}


def test_rls_off_and_open_policies(tmp_path: Path) -> None:
    _, findings = scan(
        tmp_path,
        migrations(
            "-- schema\ncreate table notes (id int);\n"
            "create table todos (id int, user_id uuid);\n"
            "alter table todos enable row level security;\n\n"
            "/* oops */\ncreate policy a on todos for select using (true);\n"
            "create policy b on todos for insert with check (true);\n"
        ),
    )
    assert [(f.check_id, f.line, f.confidence) for f in findings] == [
        ("RLS-001", 2, "certain"),
        ("RLS-002", 7, "high"),
        ("RLS-002", 8, "certain"),
    ]


def test_public_catalogue_and_service_role_policies_are_fine(tmp_path: Path) -> None:
    detection, findings = scan(
        tmp_path,
        migrations(
            "create table products (id int, name text);\n"
            "alter table products enable row level security;\n"
            "create policy r on products for select using (true);\n"
            "create policy s on products for all to service_role using (true);\n"
        ),
    )
    assert findings == []
    assert {"RLS-001", "RLS-002"} <= passed(detection)


def test_rls_is_not_checked_without_usable_migrations(tmp_path: Path) -> None:
    detection, findings = scan(tmp_path, {"a.ts": "export {}\n"})
    assert findings == [] and {"RLS-001", "RLS-002"} <= skipped(detection)
    broken, _ = scan(tmp_path / "b", migrations("create tabl x;"))
    assert {"RLS-001", "RLS-002"} <= skipped(broken)


def test_unbuilt_checks_and_gaps_never_count_as_passed(tmp_path: Path) -> None:
    detection, _ = scan(tmp_path, {"broken.ts": "export const = <<<"})
    assert {"ENV-001", "ENV-002", "AUTHZ-001", "CLI-001", "RLS-003", "GIT-002"} <= skipped(
        detection
    )
    assert not passed(detection) & skipped(detection)


def test_secret_matching_is_not_quadratic() -> None:
    started = time.monotonic()
    for prefix in ("eyJ", "sk-", "ghp_", "sb_secret_", "-----BEGIN "):
        find_secrets(prefix * (1_000_000 // len(prefix)))
    assert time.monotonic() - started < 10
