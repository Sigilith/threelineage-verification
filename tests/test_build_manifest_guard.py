import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_manifest.py"


def test_manifest_is_not_written_with_untracked_files(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("build_manifest_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "pace validation ===\"").write_text("stray")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "MANIFEST", tmp_path / "manifest.json")
    monkeypatch.setattr(module, "MANIFEST_SHA", tmp_path / "manifest.sha256")
    monkeypatch.setattr(sys, "argv", ["build_manifest.py"])
    with pytest.raises(SystemExit, match="untracked files"):
        module.main()
    assert not (tmp_path / "manifest.json").exists()


def test_manifest_guard_rejects_ignored_files(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("build_manifest_ignored_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)

    ignore = tmp_path / ".gitignore"
    ignore.write_text("*.db\\n")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", ".gitignore"], check=True
    )
    (tmp_path / "runtime.db").write_text("runtime evidence")

    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "MANIFEST", tmp_path / "manifest.json")
    monkeypatch.setattr(module, "MANIFEST_SHA", tmp_path / "manifest.sha256")
    monkeypatch.setattr(sys, "argv", ["build_manifest.py"])

    with pytest.raises(SystemExit, match="untracked files"):
        module.main()

    assert not (tmp_path / "manifest.json").exists()
