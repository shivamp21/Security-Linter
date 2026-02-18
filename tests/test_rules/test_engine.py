"""Tests for rule engine."""

import pytest
from pathlib import Path

from secscanner.ast_.model import ProjectModel, build_project_model
from secscanner.config import ScannerConfig
from secscanner.rules.engine import run_engine, load_builtin_rules


def test_load_builtin_rules():
    rules = load_builtin_rules()
    assert len(rules) >= 8
    ids = [r.rule_id for r in rules]
    assert "S001" in ids
    assert "S003" in ids


def test_run_engine_on_empty_model(tmp_path):
    config = ScannerConfig(target_path=tmp_path)
    model = ProjectModel(root=tmp_path, modules={})
    findings = run_engine(model, config)
    assert findings == []


def test_run_engine_flags_sql_injection(tmp_path):
    (tmp_path / "app.py").write_text('cursor.execute("SELECT * FROM u WHERE id = %s" % user_id)')
    py_files = list(tmp_path.glob("*.py"))
    model = build_project_model(tmp_path, py_files)
    config = ScannerConfig(target_path=tmp_path)
    findings = run_engine(model, config)
    assert any(f.rule_id == "S001" for f in findings)
