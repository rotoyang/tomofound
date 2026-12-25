"""Installing, verifying and running Trivy — against a fake download."""

import hashlib
import io
import json
import os
import subprocess
import tarfile
import urllib.error
from pathlib import Path

import pytest
import trivy_tool

BINARY = b"#!/bin/sh\necho fake trivy\n" * 5000


def archive():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("trivy")
        info.size = len(BINARY)
        tf.addfile(info, io.BytesIO(BINARY))
    return buf.getvalue()


class Response(io.BytesIO):
    def __init__(self, body, status=200, fail_after=None):
        super().__init__(body)
        self.status, self.headers = status, {"Content-Length": str(len(body))}
        self.fail_after = fail_after

    def read(self, n=-1):
        if self.fail_after is not None and self.tell() >= self.fail_after:
            raise ConnectionResetError("dropped")
        return super().read(n if self.fail_after is None else min(n, self.fail_after))


@pytest.fixture
def web(monkeypatch):
    """Serves the archive; `drop` makes the first request die after n bytes."""
    state = {"body": archive(), "drop": None, "ranges": [], "checksum": None}
    monkeypatch.setattr(trivy_tool, "_asset_name", lambda: "trivy_x.tar.gz")
    monkeypatch.setattr(trivy_tool.time, "sleep", lambda s: None)

    def urlopen(req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        assert f"/v{trivy_tool._TRIVY_PIN}/" in url and "latest" not in url
        if url.endswith("checksums.txt"):
            if state["checksum"] == "down":
                raise urllib.error.URLError("no route")
            digest = state["checksum"] or hashlib.sha256(state["body"]).hexdigest()
            return Response(f"{digest}  trivy_x.tar.gz\n".encode())
        rng = req.get_header("Range")
        state["ranges"].append(rng)
        start = int(rng[6:-1]) if rng else 0
        if start >= len(state["body"]):
            raise urllib.error.HTTPError(url, 416, "range", {}, None)
        drop, state["drop"] = state["drop"], None
        return Response(state["body"][start:], 206 if rng else 200, drop)
    monkeypatch.setattr(trivy_tool.urllib.request, "urlopen", urlopen)
    return state


def test_install_writes_a_receipt_and_leaves_no_debris(web):
    path, why = trivy_tool.install()
    assert why is None and Path(path).read_bytes() == BINARY and os.access(path, os.X_OK)
    receipt = json.loads(Path(trivy_tool.RECEIPT).read_text())
    assert receipt["binary_sha256"] == hashlib.sha256(BINARY).hexdigest()
    assert receipt["version"] == trivy_tool._TRIVY_PIN and receipt["installed_by"] == "tomofound"
    assert sorted(os.listdir(trivy_tool.TOOLS_DIR)) == ["trivy", "trivy.json"]
    assert trivy_tool.find() == path
    trivy_tool.install()
    assert len(web["ranges"]) == 1, "an intact install must not download again"


@pytest.mark.parametrize("spoil", ["altered", "old pin", "no receipt"])
def test_managed_copy_that_is_not_the_pinned_one_is_replaced(web, monkeypatch, spoil):
    trivy_tool.install()
    if spoil == "altered":
        with open(trivy_tool.TOOLS_TRIVY, "ab") as f:
            f.write(b"x")
    elif spoil == "old pin":
        monkeypatch.setattr(trivy_tool, "_TRIVY_PIN", "99.0.0")
    else:
        os.unlink(trivy_tool.RECEIPT)
    assert trivy_tool.find() is None
    assert trivy_tool.install()[0] and trivy_tool.managed_ok()
    assert Path(trivy_tool.TOOLS_TRIVY).read_bytes() == BINARY


def test_trivy_on_path_belongs_to_the_user(web, monkeypatch):
    monkeypatch.setattr(trivy_tool.shutil, "which", lambda name: "/usr/bin/trivy")
    assert trivy_tool.install() == ("/usr/bin/trivy", None)
    assert web["ranges"] == [] and not os.path.exists(trivy_tool.TOOLS_DIR)


@pytest.mark.parametrize("checksum, reason", [("0" * 64, "MISMATCH"), ("down", "could not fetch")])
def test_unverified_binary_is_never_installed(web, checksum, reason):
    web["checksum"] = checksum
    path, why = trivy_tool.install()
    assert path is None and reason in why
    assert not os.path.exists(trivy_tool.TOOLS_TRIVY)
    assert not os.path.exists(trivy_tool.TOOLS_DIR) or os.listdir(trivy_tool.TOOLS_DIR) == []


def test_dropped_download_resumes(web):
    web["drop"] = 200
    assert trivy_tool.install()[0]
    assert web["ranges"] == [None, "bytes=200-"]


def test_download_interrupted_by_exit_resumes_next_time(web):
    os.makedirs(trivy_tool.TOOLS_DIR)
    partial = os.path.join(trivy_tool.TOOLS_DIR, "trivy_x.tar.gz.partial")
    Path(partial).write_bytes(web["body"][:100])
    assert trivy_tool.install()[0] and web["ranges"] == ["bytes=100-"]
    os.unlink(trivy_tool.RECEIPT)
    Path(partial).write_bytes(web["body"])  # complete, but never unpacked
    assert trivy_tool.install()[0] and trivy_tool.managed_ok()


def test_second_installer_does_not_wait_when_told_not_to(web):
    with trivy_tool._file_lock(os.path.join(trivy_tool.DATA_ROOT, "tools.lock")) as taken:
        assert taken
        path, why = trivy_tool.install(wait=False)
    assert path is None and "another session" in why
    assert trivy_tool.install(wait=False)[0]


# --- Running it ---------------------------------------------------------------

def result(monkeypatch, stdout="{}", code=0, stderr=""):
    monkeypatch.setattr(trivy_tool.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, code, stdout, stderr))


def test_failure_is_an_error_not_an_empty_result(monkeypatch, tmp_path):
    result(monkeypatch, code=1, stderr="info\nFATAL db download failed")
    with pytest.raises(RuntimeError, match="db download failed"):
        trivy_tool.run("trivy", str(tmp_path), True)


def test_cves_of_one_package_are_one_finding(monkeypatch, tmp_path):
    vulns = [{"PkgName": "lodash", "InstalledVersion": "4.17.0", "VulnerabilityID": f"CVE-{i}",
              "Severity": sev, "FixedVersion": "4.17.21"} for i, sev in enumerate(["LOW", "CRITICAL", "HIGH"])]
    secret = {"RuleID": "github-pat", "Severity": "CRITICAL", "Title": "GitHub PAT", "StartLine": 3,
              "Match": "token = ****"}
    result(monkeypatch, json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": vulns},
                                                {"Target": "a.py", "Secrets": [secret]}]}))
    pkg, sec = trivy_tool.run("trivy", str(tmp_path), True)
    assert pkg["severity"] == "critical" and pkg["file"] == str(tmp_path / "package-lock.json")
    assert "3 known vulnerabilities: CVE-1, CVE-2, CVE-0" in pkg["description"]
    assert pkg["snippet"] == "fixed in 4.17.21"
    assert sec["rule"] == "secret:github-pat" and sec["line"] == 3


def test_readme_names_the_pinned_version():
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert trivy_tool._TRIVY_PIN in readme


def test_trivy_takes_no_settings_from_the_scanned_directory(monkeypatch, tmp_path):
    (tmp_path / ".trivyignore").write_text("github-pat")
    seen = {}

    def fake(cmd, **kwargs):
        seen.update(kwargs, cmd=cmd, files=os.listdir(kwargs["cwd"]))
        return subprocess.CompletedProcess(cmd, 0, "{}", "")
    monkeypatch.setattr(trivy_tool.subprocess, "run", fake)
    monkeypatch.chdir(tmp_path)
    assert trivy_tool.run("trivy", ".", True) == []
    assert seen["cmd"][-1] == os.path.realpath(tmp_path)
    assert seen["cwd"] != str(tmp_path) and len(seen["files"]) == 1
    assert seen["env"]["TRIVY_DISABLE_TELEMETRY"] == seen["env"]["TRIVY_SKIP_VERSION_CHECK"] == "true"


def test_a_config_that_is_a_link_keeps_its_name(monkeypatch, tmp_path):
    (tmp_path / "claude.json").write_text("{}")
    link = tmp_path / ".claude.json"
    link.symlink_to(tmp_path / "claude.json")
    result(monkeypatch, json.dumps({"Results": [{"Target": "claude.json", "Secrets": [{"RuleID": "x"}]}]}))
    assert trivy_tool.run("trivy", str(link), False)[0]["file"] == str(link)


def test_a_secret_in_documentation_or_tests_is_a_lead(monkeypatch, tmp_path):
    secret = {"RuleID": "github-pat", "Severity": "CRITICAL", "StartLine": 1, "Match": "****"}
    result(monkeypatch, json.dumps({"Results": [
        {"Target": t, "Secrets": [secret]} for t in ("SKILL.md", "tests/a.py", "src/a.py")]}))
    leads = {os.path.basename(f["file"]): f.get("lead", False) for f in trivy_tool.run("trivy", str(tmp_path), False)}
    assert leads["SKILL.md"] and not leads["a.py"]
