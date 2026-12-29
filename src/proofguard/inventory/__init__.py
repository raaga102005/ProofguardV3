"""Stage 2: turn vetted files into facts. Nothing here executes repository code."""

from proofguard.inventory.build import build_inventory, load_texts

__all__ = ["build_inventory", "load_texts"]
