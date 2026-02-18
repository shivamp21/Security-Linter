"""Rule engine: load and run rules, aggregate findings."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.config import ScannerConfig
from secscanner.reporting.finding import Finding
from secscanner.rules.base import BaseRule

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel


def load_builtin_rules() -> list[type]:
    """Import and return list of built-in rule classes."""
    from secscanner.rules.builtin.injection import SQLInjectionRule, ShellInjectionRule
    from secscanner.rules.builtin.secrets import HardcodedSecretRule
    from secscanner.rules.builtin.crypto import WeakCryptoRule
    from secscanner.rules.builtin.deserialization import UnsafeDeserializationRule
    from secscanner.rules.builtin.path_traversal import PathTraversalRule
    from secscanner.rules.builtin.auth_session import MissingAuthRule
    from secscanner.rules.builtin.design_smells import MissingAuthOnAdminRule, ClientSuppliedTrustRule
    from secscanner.rules.builtin.ssrf import SSRFRule
    from secscanner.rules.builtin.misconfig import DebugEnabledRule

    return [
        SQLInjectionRule,
        ShellInjectionRule,
        HardcodedSecretRule,
        WeakCryptoRule,
        UnsafeDeserializationRule,
        PathTraversalRule,
        MissingAuthRule,
        MissingAuthOnAdminRule,
        ClientSuppliedTrustRule,
        SSRFRule,
        DebugEnabledRule,
    ]


def run_engine(model: "ProjectModel", config: ScannerConfig) -> list[Finding]:
    """Run all enabled rules on the project model and return aggregated findings."""
    rule_classes = load_builtin_rules()
    all_findings: list[Finding] = []

    for path, module in model.modules.items():
        if module.tree is None:
            continue
        try:
            source_text = path.read_text(encoding="utf-8", errors="replace")
            source_lines = source_text.splitlines()
        except OSError:
            source_lines = []

        for rule_cls in rule_classes:
            if config.rule_ids_enabled is not None and rule_cls.rule_id not in config.rule_ids_enabled:
                continue
            if rule_cls.rule_id in config.rule_ids_disabled:
                continue
            rule = rule_cls(path=path, source_lines=source_lines)
            findings = rule.run_on_module(module, source_lines)
            all_findings.extend(findings)

        # Project-level rules (run once per model, but we do per-file for simplicity; design_smells run_on_model is called below)
        pass

    # Run project-level rules (only those that override run_on_model)
    for rule_cls in rule_classes:
        if not config.is_rule_enabled(rule_cls.rule_id):
            continue
        run_on_model = getattr(rule_cls, "run_on_model", None)
        if run_on_model is not None and run_on_model != BaseRule.run_on_model:
            rule = rule_cls(path=model.root, source_lines=[])
            project_findings = rule.run_on_model(model)
            all_findings.extend(project_findings)

    # Phase 3: secrets, dependencies, config scan, taint
    if config.scan_secrets:
        from secscanner.secrets import scan_file_for_secrets
        for path in model.modules:
            all_findings.extend(scan_file_for_secrets(path))
    if config.scan_dependencies:
        from secscanner.dependencies import extract_dependencies, check_advisories
        deps = extract_dependencies(model.root)
        all_findings.extend(check_advisories(model.root, deps))
    if config.scan_config_files:
        from secscanner.config_scan import scan_env_file, scan_yaml_json_toml, scan_dockerfile, scan_ci_config
        for name in (".env", ".env.local", ".env.production"):
            p = model.root / name
            all_findings.extend(scan_env_file(p))
        for name in ("docker-compose.yml", "docker-compose.yaml", "config.yml", "settings.yml"):
            p = model.root / name
            if p.exists():
                all_findings.extend(scan_yaml_json_toml(p))
        for p in (model.root / "Dockerfile", model.root / "Dockerfile.dev"):
            if p.exists():
                all_findings.extend(scan_dockerfile(p))
        ci_files = [model.root / ".gitlab-ci.yml", model.root / "azure-pipelines.yml"]
        workflows = model.root / ".github" / "workflows"
        if workflows.exists() and workflows.is_dir():
            ci_files.extend(workflows.glob("*.yml"))
        for p in ci_files:
            if p.exists():
                all_findings.extend(scan_ci_config(p))
    # Taint: per-module
    from secscanner.taint.tracker import track_taint, flows_to_findings
    for path, module in model.modules.items():
        if module.tree is None:
            continue
        try:
            source_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            source_lines = []
        flows = track_taint(path, module.tree, source_lines)
        all_findings.extend(flows_to_findings(flows, path, source_lines))

    # Pluggable YAML rules from rules/ or .secscanner/rules/
    from secscanner.rules.yaml_loader import discover_rules_dirs, load_yaml_rules, run_yaml_rule
    for rules_dir in discover_rules_dirs(model.root):
        for yaml_file in rules_dir.glob("*.yaml"):
            yaml_rules = load_yaml_rules(yaml_file)
            for rule in yaml_rules:
                if config.rule_ids_enabled is not None and rule.get("id") not in config.rule_ids_enabled:
                    continue
                if rule.get("id") in config.rule_ids_disabled:
                    continue
                for path in model.modules:
                    try:
                        source = path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    all_findings.extend(run_yaml_rule(rule, path, source))

    return sorted(all_findings, key=lambda f: (str(f.path), f.line))
