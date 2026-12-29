"""30 minimal pairs: 15 ownership patterns, each written for two kinds of record.

Each pair is one vulnerable app and one safe app that differ as little as possible.
Placeholders: TABLE is the table, OWNER the column naming its owner.
"""

from __future__ import annotations

from dataclasses import dataclass

DOMAINS = (("todos", "user_id"), ("invoices", "owner_id"))

_SERVER_CLIENT = """import { createServerClient } from "@supabase/ssr"
export async function createClient() {
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: {} })
}
"""
_ADMIN_CLIENT = """import { createClient } from "@supabase/supabase-js"
const key = process.env.SUPABASE_SERVICE_ROLE_KEY!
export const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, key)
"""
_BASE = {
    "package.json": "{}",
    "tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}',
    "lib/server.ts": _SERVER_CLIENT,
    "lib/admin.ts": _ADMIN_CLIENT,
}
_ROUTE = "app/api/TABLE/[id]/route.ts"
_IMPORTS = """import { createClient } from "@/lib/server"
import { admin } from "@/lib/admin"
"""
_LOGIN = """  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response("Unauthorized", { status: 401 })
"""
_DENY = 'return new Response("Forbidden", { status: 403 })'


def _handler(body: str, method: str = "GET", imports: str = "") -> str:
    signature = "req: Request, { params }: { params: { id: string } }"
    return f"{_IMPORTS}{imports}export async function {method}({signature}) {{\n{_LOGIN}{body}}}\n"


def _read(client: str = "admin", key: str = "params.id", extra: str = "") -> str:
    return (
        f'  const {{ data }} = await {client}.from("TABLE").select("*")'
        f'.eq("id", {key}){extra}.single()\n'
    )


_SEND = "  return Response.json(data)\n"
_MINE = '.eq("OWNER", user.id)'


def _rls(policy: str) -> str:
    return (
        "create table TABLE (id uuid primary key, OWNER uuid);\n"
        "alter table TABLE enable row level security;\n"
        f"create policy p on TABLE for select using ({policy});\n"
    )


_MIGRATION = "supabase/migrations/1.sql"


@dataclass(frozen=True)
class Pattern:
    name: str
    vulnerable: dict[str, str]
    safe: dict[str, str]


def _pattern(name: str, vulnerable: str, safe: str, **shared: str) -> Pattern:
    return Pattern(name, {_ROUTE: vulnerable, **shared}, {_ROUTE: safe, **shared})


def _write(verb: str, extra: str) -> str:
    call = "update(await req.json())" if verb == "update" else "delete()"
    return (
        f'  await admin.from("TABLE").{call}.eq("id", params.id){extra}\n'
        '  return new Response("ok")\n'
    )


_QUERY_ID = 'new URL(req.url).searchParams.get("id")'
_BODY_ID = "  const body = await req.json()\n"
_HELPER_IMPORT = 'import { load } from "@/lib/data"\n'
_HELPER = 'import { admin } from "@/lib/admin"\n'
_MEMBER = (
    '  const { data: member } = await admin.from("memberships").select("*")\n'
    '    .eq("user_id", user.id).eq("team_id", data.team_id).maybeSingle()\n'
    f"  if (!member) {_DENY}\n"
)
_ADMIN_ONLY = f'  if (user.app_metadata.role !== "admin") {_DENY}\n'
_AFTER = f"  if (data.OWNER !== user.id) {_DENY}\n"
_UPDATE_RETURNING = (
    '  const { data } = await admin.from("TABLE").update({ done: true })'
    '.eq("id", params.id).select().single()\n'
)


def _action(extra: str) -> str:
    return f"""'use server'
{_IMPORTS}export async function remove(id: string) {{
  const supabase = await createClient()
  const {{ data: {{ user }} }} = await supabase.auth.getUser()
  if (!user) throw new Error("Unauthorized")
  await admin.from("TABLE").delete().eq("id", id){extra}
}}
"""


PATTERNS: tuple[Pattern, ...] = (
    _pattern("read-by-id", _handler(_read() + _SEND), _handler(_read(extra=_MINE) + _SEND)),
    _pattern(
        "update-by-id",
        _handler(_write("update", ""), "PATCH"),
        _handler(_write("update", _MINE), "PATCH"),
    ),
    _pattern(
        "delete-by-id",
        _handler(_write("delete", ""), "DELETE"),
        _handler(_write("delete", _MINE), "DELETE"),
    ),
    _pattern(
        "id-from-query",
        _handler(_read(key=_QUERY_ID) + _SEND),
        _handler(_read(key=_QUERY_ID, extra=_MINE) + _SEND),
    ),
    _pattern(
        "id-from-body",
        _handler(_BODY_ID + _read(key="body.id") + _SEND, "POST"),
        _handler(_BODY_ID + _read(key="body.id", extra=_MINE) + _SEND, "POST"),
    ),
    _pattern(
        "owner-from-request",
        _handler(_read(extra='.eq("OWNER", new URL(req.url).searchParams.get("userId"))') + _SEND),
        _handler(_read(extra=_MINE) + _SEND),
    ),
    _pattern(
        "compare-after-fetch",
        _handler(_read() + "  // ownership is verified by the client\n" + _SEND),
        _handler(_read() + _AFTER + _SEND),
    ),
    Pattern(
        "check-in-helper",
        {
            _ROUTE: _handler(
                "  const data = await load(params.id, user.id)\n" + _SEND, imports=_HELPER_IMPORT
            ),
            "lib/data.ts": _HELPER
            + "export async function load(id: string, userId: string) {\n"
            + _read()
            + "  return data\n}\n",
        },
        {
            _ROUTE: _handler(
                "  const data = await load(params.id, user.id)\n" + _SEND, imports=_HELPER_IMPORT
            ),
            "lib/data.ts": _HELPER
            + "export async function load(id: string, userId: string) {\n"
            + _read(extra='.eq("OWNER", userId)')
            + "  return data\n}\n",
        },
    ),
    Pattern(
        "assert-helper",
        {
            _ROUTE: _handler(
                _read() + "  assertOwner(data, user.id)\n" + _SEND,
                imports='import { assertOwner } from "@/lib/guard"\n',
            ),
            "lib/guard.ts": "export function assertOwner(row: any, userId: string) {\n"
            '  if (!row) throw new Error("not found")\n}\n',
        },
        {
            _ROUTE: _handler(
                _read() + "  assertOwner(data, user.id)\n" + _SEND,
                imports='import { assertOwner } from "@/lib/guard"\n',
            ),
            "lib/guard.ts": "export function assertOwner(row: any, userId: string) {\n"
            '  if (row?.OWNER !== userId) throw new Error("forbidden")\n}\n',
        },
    ),
    _pattern(
        "team-membership",
        _handler(_read() + _SEND),
        _handler(_read() + _MEMBER + _SEND),
    ),
    _pattern(
        "rls-policy",
        _handler(_read("supabase") + _SEND),
        _handler(_read("supabase") + _SEND),
    ),
    _pattern(
        "service-role-bypass",
        _handler(_read("admin") + _SEND),
        _handler(_read("supabase") + _SEND),
        **{_MIGRATION: _rls("auth.uid() = OWNER")},
    ),
    Pattern(
        "server-action",
        {"app/actions.ts": _action("")},
        {"app/actions.ts": _action(_MINE)},
    ),
    _pattern(
        "admin-only",
        _handler(f"  if (!user.email) {_DENY}\n" + _read() + _SEND),
        _handler(_ADMIN_ONLY + _read() + _SEND),
    ),
    _pattern(
        "check-after-write",
        _handler(_UPDATE_RETURNING + _AFTER + _SEND, "POST"),
        _handler(
            _read() + _AFTER + _UPDATE_RETURNING.replace("{ data }", "{ error }") + _SEND, "POST"
        ),
    ),
)


@dataclass(frozen=True)
class Case:
    pattern: str
    table: str
    vulnerable: bool
    files: dict[str, str]

    @property
    def name(self) -> str:
        return f"{self.pattern}/{self.table}/{'vulnerable' if self.vulnerable else 'safe'}"


def cases() -> list[Case]:
    built = []
    for pattern in PATTERNS:
        for table, owner in DOMAINS:
            for vulnerable, extra in ((True, pattern.vulnerable), (False, pattern.safe)):
                files = dict(extra)
                if pattern.name == "rls-policy":  # here only the policy differs
                    files[_MIGRATION] = _rls("true" if vulnerable else "auth.uid() = OWNER")
                filled = {
                    path.replace("TABLE", table): text.replace("TABLE", table).replace(
                        "OWNER", owner
                    )
                    for path, text in (_BASE | files).items()
                }
                built.append(Case(pattern.name, table, vulnerable, filled))
    return built
