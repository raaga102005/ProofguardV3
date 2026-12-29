"""Small helpers over tree-sitter, and per-module facts (imports, exports, functions).

All tree walks are iterative: hostile files can nest deeply enough to overflow recursion.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())

CODE_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "function",
    }
)


def walk(node: Node) -> Iterator[Node]:
    """Pre-order traversal in source order."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def text(node: Node | None) -> str:
    return "" if node is None or node.text is None else node.text.decode("utf-8", "replace")


def line_of(node: Node) -> int:
    return node.start_point[0] + 1


def string_value(node: Node | None) -> str | None:
    """The value of a plain string literal (or a template string with no substitutions)."""
    if node is None:
        return None
    if node.type == "string":
        return text(node)[1:-1]
    if node.type == "template_string" and not any(
        c.type == "template_substitution" for c in node.named_children
    ):
        return text(node)[1:-1]
    return None


def arguments(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    return [c for c in args.named_children if c.type != "comment"]


def root_identifier(node: Node | None) -> str | None:
    """`a` for `a.b[0].c`, `await a()`, `a!.b`."""
    while node is not None:
        if node.type in {"identifier", "shorthand_property_identifier"}:
            return text(node)
        if node.type in {"member_expression", "subscript_expression"}:
            node = node.child_by_field_name("object")
        elif node.type == "call_expression":
            node = node.child_by_field_name("function")
        elif node.type in {
            "await_expression",
            "non_null_expression",
            "parenthesized_expression",
            "as_expression",
            "satisfies_expression",
        }:
            node = node.named_children[0] if node.named_children else None
        else:
            return None
    return None


def pattern_names(node: Node) -> list[str]:
    """Every identifier bound by a declaration pattern."""
    return [
        text(n)
        for n in walk(node)
        if n.type in {"identifier", "shorthand_property_identifier_pattern"}
    ]


def directives(body: Node) -> set[str]:
    """Leading string statements such as "use client" or "use server"."""
    found: set[str] = set()
    for child in body.named_children:
        if child.type == "comment":
            continue
        if child.type != "expression_statement" or not child.named_children:
            break
        value = string_value(child.named_children[0])
        if value is None:
            break
        found.add(value)
    return found


@dataclass(frozen=True)
class ImportRef:
    specifier: str
    dynamic: bool = False
    # local name -> exported name ("default" or "*" allowed)
    names: tuple[tuple[str, str], ...] = ()


@dataclass
class Module:
    path: str
    root: Node
    directives: set[str] = field(default_factory=set)
    imports: list[ImportRef] = field(default_factory=list)
    nonliteral_import: bool = False
    has_error: bool = False
    # exported name -> local name, or "" when the exported value is anonymous
    exports: dict[str, str] = field(default_factory=dict)
    # exported name -> (specifier, name in that module) for re-exports
    reexports: dict[str, tuple[str, str]] = field(default_factory=dict)
    star_exports: list[str] = field(default_factory=list)
    declarations: dict[str, Node] = field(default_factory=dict)  # local name -> value node
    anonymous_default: Node | None = None

    def imported(self, local: str) -> tuple[str, str] | None:
        for ref in self.imports:
            for name, exported in ref.names:
                if name == local:
                    return ref.specifier, exported
        return None


def parse_module(path: str, source: bytes) -> Module:
    language = _TS if path.endswith(".ts") else _TSX
    root = Parser(language).parse(source).root_node
    module = Module(path=path, root=root, directives=directives(root), has_error=root.has_error)
    for statement in root.named_children:
        if statement.type == "import_statement":
            _import(module, statement)
        elif statement.type == "export_statement":
            _export(module, statement)
        else:
            _declare(module, statement)
    for node in walk(root):
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is None or not (function.type == "import" or text(function) == "require"):
            continue
        args = arguments(node)
        specifier = string_value(args[0]) if args else None
        if specifier is None:
            module.nonliteral_import = True
        else:
            names: tuple[tuple[str, str], ...] = ()
            parent = node.parent
            if parent is not None and parent.type == "await_expression":
                parent = parent.parent
            if parent is not None and parent.type == "variable_declarator":
                target = parent.child_by_field_name("name")
                if target is not None:
                    names = tuple(
                        (n, "*" if target.type == "identifier" else n)
                        for n in pattern_names(target)
                    )
            module.imports.append(ImportRef(specifier, function.type == "import", names))
    return module


def _declare(module: Module, node: Node) -> list[str]:
    declared: list[str] = []
    if node.type in {"function_declaration", "generator_function_declaration", "class_declaration"}:
        name = text(node.child_by_field_name("name"))
        module.declarations[name] = node
        declared.append(name)
    elif node.type in {"lexical_declaration", "variable_declaration"}:
        for declarator in node.named_children:
            if declarator.type != "variable_declarator":
                continue
            target = declarator.child_by_field_name("name")
            value = declarator.child_by_field_name("value")
            if target is None:
                continue
            for name in pattern_names(target):
                declared.append(name)
                if value is not None:
                    module.declarations[name] = value
    return declared


def _clause_names(clause: Node) -> list[tuple[str, str]]:
    names: list[tuple[str, str]] = []
    for part in clause.named_children:
        if part.type == "identifier":
            names.append((text(part), "default"))
        elif part.type == "namespace_import":
            names.extend((text(c), "*") for c in part.named_children if c.type == "identifier")
        elif part.type == "named_imports":
            for spec in part.named_children:
                if spec.type != "import_specifier" or _is_type_only(spec):
                    continue
                exported = text(spec.child_by_field_name("name"))
                alias = spec.child_by_field_name("alias")
                names.append((text(alias) if alias else exported, exported))
    return names


def _is_type_only(node: Node) -> bool:
    return any(not c.is_named and c.type == "type" for c in node.children)


def _import(module: Module, node: Node) -> None:
    if _is_type_only(node):
        return  # `import type` is erased at build time: not an edge
    specifier = string_value(node.child_by_field_name("source"))
    if specifier is None:
        return
    clause = next((c for c in node.named_children if c.type == "import_clause"), None)
    if clause is None:
        module.imports.append(ImportRef(specifier))  # side-effect import
        return
    names = _clause_names(clause)
    if names:  # `import { type A }` alone is also erased
        module.imports.append(ImportRef(specifier, names=tuple(names)))


def _export(module: Module, node: Node) -> None:
    if _is_type_only(node):
        return
    specifier = string_value(node.child_by_field_name("source"))
    is_default = any(c.type == "default" for c in node.children)
    declaration = node.child_by_field_name("declaration")
    value = node.child_by_field_name("value")
    clause = next((c for c in node.named_children if c.type == "export_clause"), None)

    if specifier is not None:
        module.imports.append(ImportRef(specifier))
        if clause is None:
            module.star_exports.append(specifier)
    if clause is not None:
        for spec in clause.named_children:
            if spec.type != "export_specifier" or _is_type_only(spec):
                continue
            local = text(spec.child_by_field_name("name"))
            alias = spec.child_by_field_name("alias")
            exported = text(alias) if alias else local
            if specifier is not None:
                module.reexports[exported] = (specifier, local)
            else:
                module.exports[exported] = local
    elif declaration is not None:
        names = _declare(module, declaration)
        if is_default:
            module.exports["default"] = names[0] if names else ""
            if not names:
                module.anonymous_default = declaration
        else:
            module.exports.update({n: n for n in names})
    elif value is not None and is_default:
        if value.type == "identifier":
            module.exports["default"] = text(value)
        else:
            module.exports["default"] = ""
            module.anonymous_default = value
