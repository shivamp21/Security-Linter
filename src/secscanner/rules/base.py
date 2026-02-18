"""Base rule class for AST-based rules."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.ast_.visitor import BaseRuleVisitor

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel, ModuleInfo
    from secscanner.reporting.finding import Finding


class BaseRule(BaseRuleVisitor):
    """Rule that can run on a single file (visit) or use project model."""

    def run_on_module(self, module: "ModuleInfo", source_lines: list[str]) -> list["Finding"]:
        if module.tree is None:
            return []
        self.path = module.path
        self.source_lines = source_lines
        return self.run(module.tree)

    def run_on_model(self, model: "ProjectModel") -> list["Finding"]:
        """Override to add project-wide checks (e.g. design smells)."""
        return []
