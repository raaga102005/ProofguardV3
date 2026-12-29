"""Find where a name used in one module is defined, following imports and re-exports."""

from __future__ import annotations

from tree_sitter import Node

from proofguard.inventory.project import Resolver
from proofguard.inventory.ts import Module


class Symbols:
    def __init__(self, modules: dict[str, Module], resolver: Resolver) -> None:
        self.modules = modules
        self.resolver = resolver

    def lookup(self, module: Module, local: str) -> tuple[Module, Node] | None:
        """The defining module and value node for `local`, if it is project code."""
        if local in module.declarations:
            return module, module.declarations[local]
        imported = module.imported(local)
        if imported is None:
            return None
        return self._exported(module.path, *imported)

    def is_unresolved_project_import(self, module: Module, local: str) -> bool:
        imported = module.imported(local)
        return (
            imported is not None
            and self.resolver.is_local(module.path, imported[0])
            and self.lookup(module, local) is None
        )

    def export_of(self, module: Module, name: str) -> tuple[Module, Node] | None:
        seen: set[tuple[str, str]] = set()
        queue: list[tuple[Module, str]] = [(module, name)]
        while queue:
            current, wanted = queue.pop(0)
            if (current.path, wanted) in seen:
                continue
            seen.add((current.path, wanted))
            if wanted in current.exports:
                local = current.exports[wanted]
                if not local:
                    node = current.anonymous_default
                    return (current, node) if node is not None else None
                if local in current.declarations:
                    return current, current.declarations[local]
                imported = current.imported(local)
                if imported:
                    self._push(queue, current, *imported)
            elif wanted in current.reexports:
                self._push(queue, current, *current.reexports[wanted])
            else:
                for specifier in current.star_exports:
                    self._push(queue, current, specifier, wanted)
        return None

    def _exported(self, importer: str, specifier: str, name: str) -> tuple[Module, Node] | None:
        target = self.resolver.resolve(importer, specifier)
        if target is None or target not in self.modules:
            return None
        return self.export_of(self.modules[target], name)

    def _push(
        self, queue: list[tuple[Module, str]], source: Module, specifier: str, name: str
    ) -> None:
        target = self.resolver.resolve(source.path, specifier)
        if target is not None and target in self.modules:
            queue.append((self.modules[target], name))
