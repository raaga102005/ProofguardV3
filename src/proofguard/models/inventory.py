"""Stage 2 output: structured facts about the repository.

Detectors read these facts; they never touch the filesystem.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from proofguard.models.common import StrictModel

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"]
ClientKind = Literal["user_jwt", "service_role", "unknown", "none"]
EnvBinding = Literal["server_only", "public_prefixed", "unknown"]
Tri = Literal["yes", "no", "unknown"]
PolicyCommand = Literal["all", "select", "insert", "update", "delete"]


class ImportEdge(StrictModel):
    source: str
    target: str
    dynamic: bool = False  # literal import("..."), loaded lazily but still shipped


class ImportGraph(StrictModel):
    edges: tuple[ImportEdge, ...] = ()
    client_entries: tuple[str, ...] = ()  # files marked "use client" (plus Pages Router pages)
    client_reachable: tuple[str, ...] = ()
    # Client files with a non-literal import(): what they pull in cannot be known.
    reachability_uncertain: tuple[str, ...] = ()
    server_only_in_client: tuple[str, ...] = ()  # "server-only" modules reachable from client


class RouteFact(StrictModel):
    """One row of the route table: the factual spine of the system."""

    method: HttpMethod
    pattern: str
    handler_file: str
    line: int = Field(default=1, ge=1)
    kind: Literal["api_route", "server_action", "page_api"]
    authenticates: Tri = "unknown"
    uses_request_id: Tri = "unknown"
    touches_db: Tri = "unknown"
    compares_owner: Tri = "unknown"
    checks_role: Tri = "unknown"
    # Which Supabase client the handler uses decides whether RLS protects the route.
    db_client: ClientKind = "unknown"
    table_names: tuple[str, ...] = ()


class EnvRef(StrictModel):
    name: str
    file: str
    line: int = Field(ge=1)
    binding: EnvBinding = "unknown"
    client_reachable: bool = False


class SqlPolicy(StrictModel):
    table: str
    name: str
    command: PolicyCommand
    using_true: bool = False
    check_true: bool = False
    has_using: bool = False
    has_check: bool = False
    using_uses_auth: bool = False  # references auth.uid() or auth.jwt()
    check_uses_auth: bool = False
    permissive: bool = True
    roles: tuple[str, ...] = ()
    using_opaque: bool = False  # calls a function defined in the migrations
    check_opaque: bool = False
    source_file: str
    line: int = Field(default=1, ge=1)


class SqlTable(StrictModel):
    name: str
    rls_enabled: bool = False
    rls_forced: bool = False
    columns: tuple[str, ...] = ()
    source_file: str
    line: int = Field(default=1, ge=1)


class SqlView(StrictModel):
    name: str
    security_invoker: bool = False
    source_file: str


class SqlModel(StrictModel):
    """Result of replaying migrations in filename order."""

    migrations_found: bool = False
    parse_errors: tuple[str, ...] = ()  # any entry makes RLS checks 'Not checked'
    tables: tuple[SqlTable, ...] = ()
    policies: tuple[SqlPolicy, ...] = ()
    views: tuple[SqlView, ...] = ()


class ClientTrust(StrictModel):
    """A handler relies on a role or user id that the client sent."""

    file: str
    line: int = Field(ge=1)
    name: str
    db_client: ClientKind = "unknown"


class Inventory(StrictModel):
    import_graph: ImportGraph = ImportGraph()
    routes: tuple[RouteFact, ...] = ()
    env_refs: tuple[EnvRef, ...] = ()
    client_trust: tuple[ClientTrust, ...] = ()
    tracked_files: tuple[str, ...] = ()  # output of `git ls-files`
    sql: SqlModel = SqlModel()
    # Source files that were skipped or had syntax errors: facts may be missing.
    parse_incomplete: tuple[str, ...] = ()
