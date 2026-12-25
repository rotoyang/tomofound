"""Every test gets its own HOME; nothing may touch the real one or the network."""

import os
import shutil
import sys
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "server"
sys.path.insert(0, str(SERVER))

import intake  # noqa: E402
import scanner  # noqa: E402
import trivy_server  # noqa: E402
import trivy_tool  # noqa: E402


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    data = home / ".tomofound"
    data.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("TOMOFOUND_NO_DOWNLOADS", "1")
    monkeypatch.setattr(intake, "TOOLS_DIR", str(data / "tools"))
    monkeypatch.setattr(trivy_tool, "TOOLS_DIR", str(data / "tools"))
    monkeypatch.setattr(trivy_tool, "TOOLS_TRIVY", str(data / "tools" / "trivy"))
    monkeypatch.setattr(trivy_tool, "RECEIPT", str(data / "tools" / "trivy.json"))
    monkeypatch.setattr(trivy_tool, "DATA_ROOT", str(data))
    monkeypatch.setattr(scanner, "REPORTS_DIR", str(data / "reports"))
    monkeypatch.setattr(scanner, "CACHE_PATH", str(data / "cache.json"))
    monkeypatch.setattr(scanner, "DECISIONS_PATH", str(data / "decisions.json"))
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, **k: real_which(name, **k) if k else None)
    monkeypatch.setattr(trivy_server, "_contents_read", set())
    monkeypatch.setattr(trivy_server, "_reading", {})
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(trivy_server, "_open_roots", [])
    assert os.path.expanduser("~") == str(home)
    return home


@pytest.fixture
def put(home):
    """put("path/under/home", text) -> absolute path as str"""
    def write(rel, content="", mode=None):
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        if mode is not None:
            path.chmod(mode)
        return str(path)
    return write
