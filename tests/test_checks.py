"""GIT-002, RLS-003 and CLI-001: each with vulnerable cases and safe look-alikes."""

from __future__ import annotations

from pathlib import Path

import pytest

from proofguard.detectors import run_detectors, to_findings
from proofguard.ingest import IngestLimits, snapshot_from_git_dir
from proofguard.inventory import build_inventory as make_inventory
from proofguard.inventory import load_texts
from proofguard.registry import load_registry
from proofguard.scan import scan_ingested
from tests.test_detectors import STRIPE, ids, migrations, passed, scan, skipped
from tests.test_ingest import URL, build_repo, git

TABLE = (
    "create table notes (id int, user_id uuid, title text);\n"
    "alter table notes enable row level security;\n"
)
OWN_READ = "create policy r on notes for select using (auth.uid() = user_id);\n"


@pytest.mark.parametrize(
    "policy",
    [
        "for insert with check (auth.role() = 'authenticated')",
        "for update using (title is not null)",
        "for update using (auth.uid() = user_id) with check (length(title) > 0)",
        "for delete to authenticated using (id > 0)",
    ],
)
def test_weak_write_policy(tmp_path: Path, policy: str) -> None:
    sql = TABLE + OWN_READ + f"create policy w on notes {policy};\n"
    _, findings = scan(tmp_path, migrations(sql))
    assert [(f.check_id, f.line) for f in findings] == [("RLS-003", 4)]


@pytest.mark.parametrize(
    "policies",
    [
        OWN_READ + "create policy w on notes for insert with check (auth.uid() = user_id);",
        OWN_READ + "create policy w on notes for update using (auth.uid() = user_id);",
        OWN_READ + "create policy w on notes for all to service_role using (id > 0);",
        "create policy r on notes for select using (title is not null);\n"
        "create policy w on notes for delete using (id > 0);",
        OWN_READ + "create policy w on notes for delete using (id > 0);\n"
        "create policy g on notes as restrictive for delete using (auth.uid() = user_id);",
    ],
)
def test_sound_write_policies_pass(tmp_path: Path, policies: str) -> None:
    detection, findings = scan(tmp_path, migrations(TABLE + policies))
    assert "RLS-003" not in ids(findings) and "RLS-003" in passed(detection)


def test_policy_using_a_function_is_not_judged(tmp_path: Path) -> None:
    sql = (
        TABLE
        + OWN_READ
        + "create function mine(i int) returns boolean language sql as 'select true';\n"
        + "create policy w on notes for delete using (mine(id));\n"
    )
    detection, findings = scan(tmp_path, migrations(sql))
    assert findings == [] and "RLS-003" in skipped(detection)


ROUTE = "app/api/x/route.ts"
HEAD = (
    'import { createClient } from "@supabase/supabase-js"\n'
    "const db = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)\n"
    "export async function POST(req: Request) {\n"
    "  const { data: { user } } = await db.auth.getUser()\n"
)


def handler(body: str) -> dict[str, str]:
    return {ROUTE: HEAD + body + "\n  return Response.json({})\n}\n"}


@pytest.mark.parametrize(
    "body",
    [
        'const { role } = await req.json(); if (role !== "admin") return new Response()',
        "const body = await req.json(); if (body.isAdmin) { await db.from('t').select() }",
        "const { userId } = await req.json(); await db.from('t').select().eq('user_id', userId)",
        "const body = await req.json(); await db.from('t').insert({ user_id: body.userId })",
        "const body = await req.json(); await db.from('p').update({ role: body.role })",
        "const id = new URL(req.url).searchParams.get('userId');"
        " await db.from('t').delete().eq('user_id', id)",
        "const form = await req.formData();"
        " await db.from('t').insert({ owner_id: String(form.get('ownerId')) })",
    ],
)
def test_client_supplied_identity(tmp_path: Path, body: str) -> None:
    _, findings = scan(tmp_path, handler(body))
    assert "CLI-001" in ids(findings)


@pytest.mark.parametrize(
    "body",
    [
        "await db.from('t').insert({ user_id: user.id })",
        "const { userId } = await req.json();"
        " if (userId !== user.id) return new Response(null, { status: 403 });"
        " await db.from('t').select().eq('user_id', userId)",
        "const { userId } = await req.json();"
        " const { data: me } = await db.from('p').select().eq('id', user.id).single();"
        " if (me.role !== 'admin') return new Response();"
        " await db.from('t').delete().eq('user_id', userId)",
        "const { userId } = await req.json(); await requireAdmin();"
        " await db.from('t').delete().eq('user_id', userId)",
        "const { title } = await req.json();"
        " await db.from('t').insert({ title, user_id: user.id })",
        "const { userId } = await req.json(); console.log(userId)",
        "const { role } = await req.json(); if (role === undefined) return new Response()",
    ],
)
def test_verified_or_unused_values_are_fine(tmp_path: Path, body: str) -> None:
    detection, findings = scan(tmp_path, handler(body))
    assert "CLI-001" not in ids(findings) and "CLI-001" in passed(detection)


def test_server_action_arguments_are_client_input(tmp_path: Path) -> None:
    source = (
        '"use server"\nimport { db } from "../lib/db"\n'
        "export async function save(userId: string, title: string) {\n"
        "  await db.from('t').insert({ user_id: userId, title })\n}\n"
    )
    _, findings = scan(tmp_path, {"app/actions.ts": source})
    assert [(f.check_id, f.line) for f in findings] == [("CLI-001", 4)]


@pytest.mark.parametrize(("wrapper", "found"), [("withAuth", True), ("withAdmin", False)])
def test_only_an_admin_wrapper_vouches_for_the_caller(
    tmp_path: Path, wrapper: str, found: bool
) -> None:
    source = (
        'import { db } from "../../../lib/db"\n'
        f"export const POST = {wrapper}(async (req: Request) => {{\n"
        "  const { role } = await req.json()\n"
        "  await db.from('p').update({ role: role })\n})\n"
    )
    _, findings = scan(tmp_path, {ROUTE: source})
    assert ("CLI-001" in ids(findings)) is found


def commit(repo: Path, files: dict[str, bytes]) -> None:
    entries = "".join(
        f"100644 blob {git(repo, 'hash-object', '-w', '--stdin', stdin=data)}\t{name}\0"
        for name, data in files.items()
    )
    tree = git(repo, "mktree", "-z", stdin=entries.encode())
    head = git(repo, "rev-parse", "HEAD")
    git(repo, "update-ref", "HEAD", git(repo, "commit-tree", tree, "-p", head, "-m", "next"))


def history_repo(tmp_path: Path) -> Path:
    repo = build_repo(tmp_path, {".env": f"STRIPE_SECRET_KEY={STRIPE}\n".encode()})
    commit(repo, {".env.example": b"STRIPE_SECRET_KEY=\n"})
    return repo


def test_removed_secret_is_found_in_history(tmp_path: Path) -> None:
    result = snapshot_from_git_dir(history_repo(tmp_path), tmp_path / "out", URL, history=True)
    report = scan_ingested(result, load_registry())
    (finding,) = [f for f in report.findings if f.check_id == "GIT-002"]
    assert (finding.file, finding.line) == (".env", 1)
    assert finding.snippet_redacted.startswith("in commit ")
    assert STRIPE not in report.model_dump_json()


def test_history_is_only_read_when_asked(tmp_path: Path) -> None:
    result = snapshot_from_git_dir(history_repo(tmp_path), tmp_path / "out", URL)
    detection = run_detectors(make_inventory(result), load_texts(result), load_registry())
    assert result.history is None and "GIT-002" in skipped(detection)
    assert to_findings(detection, load_registry()) == []


def test_partial_history_is_not_a_pass(tmp_path: Path) -> None:
    result = snapshot_from_git_dir(
        history_repo(tmp_path), tmp_path / "out", URL, IngestLimits(max_commits=1), history=True
    )
    report = scan_ingested(result, load_registry())
    assert "GIT-002" in {n.check_id for n in report.not_checked}
