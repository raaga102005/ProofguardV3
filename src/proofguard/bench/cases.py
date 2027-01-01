"""Benchmark cases: 33 ownership patterns, each written for three kinds of record.

Each pair is one vulnerable app and one safe app that differ as little as possible.
The first 15 patterns are v0, which the fact gate was tuned on. The other 10 were added
later. The last 8 ("fresh") were written before the gate learned to tell an enforced
comparison from an ignored one, by someone who already had that change in mind. All have
the same author as the detector.
Placeholders: TABLE is the table, OWNER the column naming its owner.
"""

from __future__ import annotations

from dataclasses import dataclass

DOMAINS = (("todos", "user_id"), ("invoices", "owner_id"), ("projects", "created_by"))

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


def _plain(body: str) -> str:
    """A handler with no login step."""
    signature = "req: Request, { params }: { params: { id: string } }"
    return f"{_IMPORTS}export async function POST({signature}) {{\n{body}}}\n"


_PAGES = "pages/api/TABLE/[id].ts"


def _pages(extra: str) -> str:
    return f"""{_IMPORTS}export default async function handler(req, res) {{
{_LOGIN}{_read(key="req.query.id", extra=extra)}  res.json(data)
}}
"""


_PRISMA_LIB = (
    'import { PrismaClient } from "@prisma/client"\nexport const prisma = new PrismaClient()\n'
)
_PRISMA_IMPORT = 'import { prisma } from "@/lib/db"\n'
_PARENT = (
    '  const { data: parent } = await admin.from("TABLE").select("id")'
    '.eq("id", params.id).eq("OWNER", user.id).maybeSingle()\n'
    '  if (!parent) return new Response("Not found", { status: 404 })\n'
)
_CHILDREN = (
    '  const { data } = await admin.from("comments").select("*").eq("TABLE_id", params.id)\n'
)
_TEAM = 'new URL(req.url).searchParams.get("teamId")'
_TEAM_LIST = (
    f"  const teamId = {_TEAM}\n"
    '  const { data } = await admin.from("TABLE").select("*").eq("team_id", teamId)\n'
)
_TEAM_CHECK = (
    '  const { data: member } = await admin.from("memberships").select("*")\n'
    f'    .eq("user_id", user.id).eq("team_id", {_TEAM}).maybeSingle()\n'
    f"  if (!member) {_DENY}\n"
)
_DELETE = '  await admin.from("TABLE").delete().eq("id", params.id)\n  return new Response("ok")\n'
_SIGNED = (
    '  const sig = req.headers.get("x-signature")\n'
    '  const want = createHmac("sha256", process.env.HOOK_SECRET!)'
    '.update(params.id).digest("hex")\n'
    f"  if (sig !== want) {_DENY}\n"
)
_MINE_FLAG = "  const mine = data.OWNER === user.id\n"
_HMAC = 'import { createHmac } from "crypto"\n'
_STRICT = 'new URL(req.url).searchParams.get("strict")'
_WRAPPER = """import { createClient } from "@/lib/server"
export function withUser(handler: any) {
  return async (req: Request, context: any) => {
    const supabase = await createClient()
    const { data: { user } } = await supabase.auth.getUser()
    if (!user) return new Response("Unauthorized", { status: 401 })
    return handler(req, context, user)
  }
}
"""


def _wrapped(extra: str) -> str:
    return (
        'import { admin } from "@/lib/admin"\nimport { withUser } from "@/lib/auth"\n'
        "export const GET = withUser(async (req: Request, { params }: any, user: any) => {\n"
        f"{_read(extra=extra)}{_SEND}}})\n"
    )


def _arrow(extra: str) -> str:
    signature = "req: Request, { params }: { params: { id: string } }"
    return (
        f"{_IMPORTS}export const GET = async ({signature}) => {{\n"
        f"{_LOGIN}{_read(extra=extra)}{_SEND}}}\n"
    )


NEW_PATTERNS: tuple[Pattern, ...] = (
    Pattern("pages-api", {_PAGES: _pages("")}, {_PAGES: _pages(_MINE)}),
    _pattern(
        "prisma",
        _handler(
            "  const data = await prisma.TABLE.findUnique({ where: { id: params.id } })\n" + _SEND,
            imports=_PRISMA_IMPORT,
        ),
        _handler(
            "  const data = await prisma.TABLE.findFirst("
            "{ where: { id: params.id, OWNER: user.id } })\n" + _SEND,
            imports=_PRISMA_IMPORT,
        ),
        **{"lib/db.ts": _PRISMA_LIB},
    ),
    _pattern(
        "child-of-parent",
        _handler(_CHILDREN + _SEND),
        _handler(_PARENT + _CHILDREN + _SEND),
    ),
    _pattern(
        "list-by-team", _handler(_TEAM_LIST + _SEND), _handler(_TEAM_CHECK + _TEAM_LIST + _SEND)
    ),
    _pattern("unsigned-webhook", _plain(_DELETE), _HMAC + _plain(_SIGNED + _DELETE)),
    _pattern(
        "optional-check",
        _handler(_read() + f"  if ({_STRICT} && data.OWNER !== user.id) {_DENY}\n" + _SEND),
        _handler(_read() + _AFTER + _SEND),
    ),
    _pattern(
        "ignored-check",
        _handler(_read() + _MINE_FLAG + "  console.log(mine)\n" + _SEND),
        _handler(_read() + _MINE_FLAG + f"  if (!mine) {_DENY}\n" + _SEND),
    ),
    _pattern("auth-wrapper", _wrapped(""), _wrapped(_MINE), **{"lib/auth.ts": _WRAPPER}),
    _pattern("arrow-export", _arrow(""), _arrow(_MINE)),
    _pattern(
        "comment-decoy",
        _handler("  // row level security protects this\n" + _read() + _SEND),
        _handler("  // row level security protects this\n" + _read(extra=_MINE) + _SEND),
    ),
)


_IS_MINE = "data.OWNER === user.id"
_NOT_MINE = "data.OWNER !== user.id"
_OWNS_IMPORT = 'import { isOwner } from "@/lib/owns"\n'
_OWNS = "export function isOwner(row: any, userId: string) {\n  return row?.OWNER === userId\n}\n"


def _checked(check: str, send: str = _SEND) -> str:
    """Fetch the record, run some lines about its owner, then answer."""
    return _handler(_read() + check + send)


def _strict(check: str) -> str:
    return f"  if ({_STRICT}) {{\n  {check}  }}\n"


# Written before the gate was changed to require that a comparison be enforced.
FRESH_PATTERNS: tuple[Pattern, ...] = (
    _pattern("nested-optional", _checked(_strict(_AFTER)), _checked(_AFTER)),
    _pattern(
        "logged-mismatch",
        _checked(f'  if ({_NOT_MINE}) console.warn("not the owner")\n'),
        _checked(_AFTER),
    ),
    _pattern(
        "unrelated-condition",
        _checked(f"  if (user.email && {_NOT_MINE}) {_DENY}\n"),
        _checked(f"  if (data && {_NOT_MINE}) {_DENY}\n"),
    ),
    _pattern(
        "flag-returned",
        _checked(f"  const allowed = {_IS_MINE}\n", "  return Response.json({ data, allowed })\n"),
        _checked(f"  const allowed = {_IS_MINE}\n  if (!allowed) {_DENY}\n"),
    ),
    _pattern(
        "ternary-label",
        _checked(
            f'  const label = {_IS_MINE} ? "mine" : "theirs"\n',
            "  return Response.json({ data, label })\n",
        ),
        _checked("", f"  return {_IS_MINE} ? Response.json(data) : new Response(null)\n"),
    ),
    _pattern(
        "predicate-helper",
        _handler(_read() + "  isOwner(data, user.id)\n" + _SEND, imports=_OWNS_IMPORT),
        _handler(
            _read() + f"  if (!isOwner(data, user.id)) {_DENY}\n" + _SEND, imports=_OWNS_IMPORT
        ),
        **{"lib/owns.ts": _OWNS},
    ),
    _pattern(
        "filtered-copy",
        _checked("  const visible = [data].filter((row) => row.OWNER === user.id)\n"),
        _checked(
            "  const visible = [data].filter((row) => row.OWNER === user.id)\n",
            "  return Response.json(visible)\n",
        ),
    ),
    _pattern(
        "missing-record-only",
        _checked(f"  if (!data) {_DENY}\n"),
        _checked(f"  if (!data || {_NOT_MINE}) {_DENY}\n"),
    ),
)


@dataclass(frozen=True)
class Case:
    pattern: str
    table: str
    vulnerable: bool
    files: dict[str, str]
    split: str = "v0"

    @property
    def name(self) -> str:
        return f"{self.pattern}/{self.table}/{'vulnerable' if self.vulnerable else 'safe'}"


def cases() -> list[Case]:
    built = []
    splits = [("v0", p) for p in PATTERNS] + [("new", p) for p in NEW_PATTERNS]
    splits += [("fresh", p) for p in FRESH_PATTERNS]
    for split, pattern in splits:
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
                built.append(Case(pattern.name, table, vulnerable, filled, split))
    return built
