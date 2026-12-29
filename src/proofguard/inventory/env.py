"""Every environment variable the code reads, and whether it can reach the browser."""

from __future__ import annotations

from tree_sitter import Node

from proofguard.inventory.ts import Module, line_of, string_value, text, walk
from proofguard.models import EnvRef
from proofguard.models.inventory import EnvBinding

PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "PUBLIC_", "EXPO_PUBLIC_")
_ENV_OBJECTS = frozenset({"process.env", "import.meta.env"})


def _names(node: Node) -> list[str]:
    if node.type == "member_expression":
        if text(node.child_by_field_name("object")) in _ENV_OBJECTS:
            return [text(node.child_by_field_name("property"))]
    elif node.type == "subscript_expression":
        if text(node.child_by_field_name("object")) in _ENV_OBJECTS:
            value = string_value(node.child_by_field_name("index"))
            return [value] if value else []
    elif node.type == "variable_declarator":
        target, value_node = node.child_by_field_name("name"), node.child_by_field_name("value")
        if target is not None and text(value_node) in _ENV_OBJECTS:
            names = []
            for part in target.named_children:
                key = part.child_by_field_name("key") if part.type == "pair_pattern" else part
                if part.type == "object_assignment_pattern":
                    key = part.child_by_field_name("left")
                names.append(text(key))
            return names
    return []


def env_refs(modules: dict[str, Module], client_reachable: set[str]) -> list[EnvRef]:
    refs: dict[tuple[str, str, int], EnvRef] = {}
    for path, module in modules.items():
        for node in walk(module.root):
            for name in _names(node):
                binding: EnvBinding = (
                    "public_prefixed" if name.startswith(PUBLIC_PREFIXES) else "server_only"
                )
                line = line_of(node)
                refs[(path, name, line)] = EnvRef(
                    name=name,
                    file=path,
                    line=line,
                    binding=binding,
                    client_reachable=path in client_reachable,
                )
    return [refs[k] for k in sorted(refs)]
