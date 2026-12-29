"""Inventory tests run on small fake projects written to disk. Nothing is executed."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from proofguard.ingest import IngestResult
from proofguard.inventory import build_inventory
from proofguard.models import Inventory, RepoSnapshot, RouteFact, SkippedFile, SourceFile


def make(tmp_path: Path, files: dict[str, str], *skipped: SkippedFile) -> Inventory:
    records = []
    for path, content in files.items():
        target = tmp_path.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode()
        target.write_bytes(data)
        records.append(
            SourceFile(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        )
    snapshot = RepoSnapshot(
        repo_url="https://github.com/o/r",
        files=tuple(records),
        tracked_paths=tuple(sorted(files)),
        skipped=skipped,
    )
    return build_inventory(IngestResult(snapshot=snapshot, root=tmp_path))


TSCONFIG = """{
  // comments and trailing commas are legal here
  "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"], }, },
}"""

SERVER_CLIENT = """
import { createServerClient } from "@supabase/ssr"
export async function createClient() {
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: {} })
}
"""

ADMIN_CLIENT = """
import { createClient } from "@supabase/supabase-js"
const key = process.env.SUPABASE_SERVICE_ROLE_KEY!
export const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, key)
"""


def route(tmp_path: Path, body: str, **extra: str) -> RouteFact:
    files = {
        "package.json": "{}",
        "tsconfig.json": TSCONFIG,
        "lib/server.ts": SERVER_CLIENT,
        "lib/admin.ts": ADMIN_CLIENT,
        "app/api/todos/[id]/route.ts": body,
        **{name.replace("__", "/") + ".ts": source for name, source in extra.items()},
    }
    (found,) = make(tmp_path, files).routes
    return found


VULNERABLE = """
import { createClient } from "@/lib/server"
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response("no", { status: 401 })
  const { data } = await supabase.from("todos").select("*").eq("id", params.id).single()
  return Response.json(data)
}
"""


def test_missing_owner_check_is_visible(tmp_path: Path) -> None:
    fact = route(tmp_path, VULNERABLE)
    assert (fact.method, fact.pattern) == ("GET", "/api/todos/[id]")
    assert fact.authenticates == "yes"
    assert fact.uses_request_id == "yes"
    assert fact.touches_db == "yes"
    assert fact.compares_owner == "no"
    assert fact.db_client == "user_jwt"
    assert fact.table_names == ("todos",)


def test_owner_filter_using_the_session_user_counts(tmp_path: Path) -> None:
    safe = VULNERABLE.replace(".single()", '.eq("user_id", user.id).single()')
    assert route(tmp_path, safe).compares_owner == "yes"


def test_owner_comparison_after_fetch_counts(tmp_path: Path) -> None:
    safe = VULNERABLE.replace(
        "return Response.json(data)",
        'if (data.owner_id !== user.id) return new Response("x", { status: 403 })\n'
        "  return Response.json(data)",
    )
    assert route(tmp_path, safe).compares_owner == "yes"


def test_owner_value_taken_from_the_request_does_not_count(tmp_path: Path) -> None:
    decoy = VULNERABLE.replace(
        ".single()", '.eq("user_id", new URL(req.url).searchParams.get("userId")).single()'
    )
    assert route(tmp_path, decoy).compares_owner == "no"


def test_comment_and_uncalled_helper_do_not_count(tmp_path: Path) -> None:
    decoy = VULNERABLE + (
        "// ownership verified\n"
        "function isOwner(row: any, user: any) { return row.user_id === user.id }\n"
    )
    assert route(tmp_path, decoy).compares_owner == "no"


def test_check_inside_an_imported_helper_counts(tmp_path: Path) -> None:
    body = VULNERABLE.replace(
        "return Response.json(data)", "assertOwner(data, user)\n  return Response.json(data)"
    ).replace('"@/lib/server"', '"@/lib/server"\nimport { assertOwner } from "@/lib/auth"')
    helper = (
        "export function assertOwner(row: any, u: any) {\n"
        '  if (row.user_id !== u.id) throw new Error("forbidden")\n}\n'
    )
    assert route(tmp_path, body, lib__auth=helper).compares_owner == "yes"


def test_identity_passed_inside_an_object_stays_trusted(tmp_path: Path) -> None:
    body = VULNERABLE.replace(
        'await supabase.from("todos").select("*").eq("id", params.id).single()',
        "await find({ uuid: user?.id || '' })",
    ).replace('"@/lib/server"', '"@/lib/server"\nimport { find } from "@/lib/find"')
    helper = (
        'import { admin } from "./admin"\n'
        "export const find = async ({ uuid }: { uuid: string }) =>\n"
        '  admin.from("customers").select("*").eq("id", uuid)\n'
    )
    assert route(tmp_path, body, lib__find=helper).compares_owner == "yes"
    spoofed = body.replace("user?.id || ''", "params.id")
    assert route(tmp_path / "b", spoofed, lib__find=helper).compares_owner == "no"


def test_unresolvable_helper_means_unknown_not_no(tmp_path: Path) -> None:
    body = VULNERABLE.replace(
        "return Response.json(data)", "assertOwner(data, user)\n  return Response.json(data)"
    ).replace('"@/lib/server"', '"@/lib/server"\nimport { assertOwner } from "@/lib/missing"')
    assert route(tmp_path, body).compares_owner == "unknown"


def test_service_role_client_is_recognised_through_an_import(tmp_path: Path) -> None:
    body = """
import { admin } from "../../../../lib/admin"
export const DELETE = async (_: Request, { params }: any) => {
  await admin.from("todos").delete().eq("id", params.id)
  return new Response()
}
"""
    fact = route(tmp_path, body)
    assert fact.db_client == "service_role"
    assert fact.authenticates == "no"


def test_auth_wrapper_is_unknown_and_handler_is_still_analysed(tmp_path: Path) -> None:
    body = """
import { withAuth } from "some-package"
import { admin } from "@/lib/admin"
export const GET = withAuth(async (req: Request) => Response.json(await admin.from("t").select()))
"""
    fact = route(tmp_path, body)
    assert fact.authenticates == "unknown"
    assert fact.touches_db == "yes"


def test_server_actions_and_pages_api(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "app/actions.ts": '"use server"\nexport async function remove(todoId: string) {}\n',
            "src/pages/api/users/index.ts": (
                'export default function handler(req, res) {\n  if (req.method === "POST") {}\n}\n'
            ),
            "app/(shop)/api/x/route.ts": "export function POST() {}\n",
        },
    )
    found = {(r.kind, r.method, r.pattern) for r in inventory.routes}
    assert found == {
        ("server_action", "POST", "action:app/actions.ts#remove"),
        ("page_api", "POST", "/api/users"),
        ("api_route", "POST", "/api/x"),
    }
    action = next(r for r in inventory.routes if r.kind == "server_action")
    assert action.uses_request_id == "yes"


def test_client_reachability_and_env(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "tsconfig.json": TSCONFIG,
            "app/page.tsx": '"use client"\nimport { list } from "@/components"\n'
            'import type { T } from "@/types"\n'
            'import { save } from "@/app/actions"\n',
            "components/index.ts": 'export * from "./List"\n',
            "components/List.tsx": 'import { db } from "../lib/db"\nexport const list = db\n',
            "lib/db.ts": "export const db = process.env.NEXT_PUBLIC_SERVICE_ROLE_KEY\n",
            "types.ts": "export type T = string\n",
            "app/actions.ts": '"use server"\nimport "../lib/secret"\n'
            "export async function save() {}\n",
            "lib/secret.ts": "const { STRIPE_KEY } = process.env\n",
        },
    )
    reachable = set(inventory.import_graph.client_reachable)
    assert reachable == {"app/page.tsx", "components/index.ts", "components/List.tsx", "lib/db.ts"}
    refs = {(e.name, e.client_reachable, e.binding) for e in inventory.env_refs}
    assert refs == {
        ("NEXT_PUBLIC_SERVICE_ROLE_KEY", True, "public_prefixed"),
        ("STRIPE_KEY", False, "server_only"),
    }


def test_pages_router_strips_server_data_imports(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "pages/index.tsx": 'import { load } from "../lib/server"\n'
            'import { ui } from "../lib/ui"\n'
            "export async function getServerSideProps() { return { props: await load() } }\n"
            "export default function Page() { return ui }\n",
            "lib/server.ts": "export const load = 1\n",
            "lib/ui.ts": "export const ui = 1\n",
        },
    )
    assert set(inventory.import_graph.client_reachable) == {"pages/index.tsx", "lib/ui.ts"}


def test_dynamic_import_and_server_only_are_recorded(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "a.tsx": '"use client"\nimport "./s"\nexport const f = (n) => import(n)\n',
            "s.ts": 'import "server-only"\n',
        },
    )
    assert inventory.import_graph.reachability_uncertain == ("a.tsx",)
    assert inventory.import_graph.server_only_in_client == ("s.ts",)


def test_migrations_are_replayed_in_order(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "supabase/migrations/001_init.sql": """
              create table todos (id int, user_id uuid);
              create table notes (id int);
              create table gone (id int);
              alter table todos enable row level security;
              alter table notes enable row level security;
              create policy "all" on todos for select using (true);
              create policy old on todos for delete using (true);
              create view v as select * from todos;
              create view w with (security_invoker = true) as select * from todos;
            """,
            "supabase/migrations/002_change.sql": """
              alter table notes disable row level security;
              alter policy "all" on todos using (auth.uid() = user_id);
              drop policy old on public.todos;
              drop table gone;
              create policy ins on todos for insert with check (true);
            """,
        },
    )
    sql = inventory.sql
    assert sql.migrations_found and not sql.parse_errors
    assert {t.name: t.rls_enabled for t in sql.tables} == {"todos": True, "notes": False}
    assert next(t for t in sql.tables if t.name == "todos").columns == ("id", "user_id")
    policies = {p.name: p for p in sql.policies}
    assert set(policies) == {"all", "ins"}
    assert policies["all"].using_uses_auth and not policies["all"].using_true
    assert policies["ins"].check_true and policies["ins"].command == "insert"
    assert {v.name: v.security_invoker for v in sql.views} == {"v": False, "w": True}


def test_unanalysable_sql_is_reported(tmp_path: Path) -> None:
    inventory = make(
        tmp_path,
        {
            "supabase/migrations/001.sql": "create tabl nope;",
            "supabase/migrations/002.sql": (
                "do $$ begin execute 'alter table x disable row level security'; end $$;"
            ),
        },
        SkippedFile(path="supabase/migrations/000.sql", reason="too_large"),
    )
    assert len(inventory.sql.parse_errors) == 3
    assert "supabase/migrations/000.sql" in inventory.parse_incomplete


def test_no_migrations(tmp_path: Path) -> None:
    assert make(tmp_path, {"schema.sql": "create table a (id int);"}).sql.migrations_found is False


def test_hostile_input_does_not_crash(tmp_path: Path) -> None:
    deep = "const a = " + "[" * 5000 + "]" * 5000
    inventory = make(
        tmp_path,
        {
            "deep.ts": deep,
            "broken.tsx": "export const = <<<",
            "tsconfig.json": '{"extends": "./tsconfig.json"',
            "supabase/migrations/1.sql": "select " + "(" * 20000 + "1" + ")" * 20000,
        },
    )
    assert "broken.tsx" in inventory.parse_incomplete
    assert inventory.sql.parse_errors


UNSCOPED_UPDATE = (
    'const { data } = await supabase.from("todos").update({ done: true })'
    '.eq("id", params.id).select().single()\n'
)


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        # the check comes after the change
        (UNSCOPED_UPDATE + '  if (data.user_id !== user.id) return new Response("x")', "no"),
        # an owner value in the payload takes the record over; it does not guard it
        ('await supabase.from("todos").update({ user_id: user.id }).eq("id", params.id)', "no"),
        # a later, scoped read does not undo an unscoped delete
        (
            'await supabase.from("todos").delete().eq("id", params.id)\n'
            '  await supabase.from("todos").select("*").eq("user_id", user.id)',
            "no",
        ),
        ('await supabase.from("todos").delete().eq("id", params.id).eq("user_id", user.id)', "yes"),
        ('await supabase.from("todos").delete().match({ id: params.id, user_id: user.id })', "yes"),
        (
            'const { data: row } = await supabase.from("todos").select("*")'
            '.eq("id", params.id).single()\n'
            '  if (row.user_id !== user.id) return new Response("x")\n'
            '  await supabase.from("todos").delete().eq("id", params.id)',
            "yes",
        ),
    ],
    ids=["check-after", "payload-owner", "later-read", "scoped", "match", "check-before"],
)
def test_ownership_must_guard_the_write(tmp_path: Path, statements: str, expected: str) -> None:
    body = VULNERABLE.replace(
        'const { data } = await supabase.from("todos").select("*").eq("id", params.id).single()',
        statements,
    )
    assert route(tmp_path, body).compares_owner == expected
