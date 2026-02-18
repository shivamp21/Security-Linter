"""Tests for repository crawler."""

from pathlib import Path

from secscanner.crawler.repo import crawl_repository


def test_crawl_repository_finds_py_files(tmp_path):
    (tmp_path / "a.py").write_text("x = 1")
    (tmp_path / "b.py").write_text("y = 2")
    (tmp_path / "sub").mkdir(parents=True, exist_ok=True)
    (tmp_path / "sub" / "c.py").write_text("z = 3")
    found = crawl_repository(tmp_path, respect_gitignore=False)
    assert len(found) >= 3
    names = [f.name for f in found]
    assert "a.py" in names
    assert "b.py" in names
    assert "c.py" in names


def test_crawl_excludes_venv(tmp_path):
    (tmp_path / "app.py").write_text("x = 1")
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "lib").mkdir(parents=True)
    (tmp_path / "venv" / "lib" / "x.py").write_text("y = 2")
    found = crawl_repository(tmp_path, respect_gitignore=False)
    # venv directory should be excluded (path contains venv as segment)
    found_strs = [str(p).replace("\\", "/") for p in found]
    assert not any("/venv/" in s or s.endswith("/venv") for s in found_strs), found_strs
    assert any(p.name == "app.py" for p in found)
