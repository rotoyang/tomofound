"""Trivy: install the pinned build, prove it is the one we installed, run it."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile

from intake import DATA_ROOT, TOOLS_DIR

_EXE = ".exe" if os.name == "nt" else ""
TOOLS_TRIVY = os.path.join(TOOLS_DIR, "trivy" + _EXE)
RECEIPT = os.path.join(TOOLS_DIR, "trivy.json")

# Socket timeout — how long a single read may stall, NOT a bound on total
# download time. A slow-but-steady connection never trips it.
_TRIVY_SOCKET_TIMEOUT_SEC = 300
# Wall-clock bound on the whole download. Needed because the socket timeout
# above is not one: without this a slow link can hold an MCP tool call open
# indefinitely, past whatever request timeout the client enforces.
_TRIVY_DOWNLOAD_BUDGET_SEC = 600
# Retries for a dropped connection. Each resumes via Range from what already
# landed, so this is about surviving a blip, not re-fetching 48 MB three times.
# The wall-clock budget spans all attempts, so this cannot extend the ceiling.
_TRIVY_DOWNLOAD_ATTEMPTS = 3
# The DOWNLOAD is the compressed archive: ~48 MB, measured. It expands to a
# ~165 MB binary on disk — do not confuse the two when sizing budgets or
# telling users what to expect. The cap defends against a malicious redirect
# into a huge blob, so it wants real headroom over 48 MB, not over 165.
_TRIVY_DOWNLOAD_MAX_BYTES = 200 * 1024 * 1024

# Pinned Trivy release. We deliberately do NOT install `releases/latest`:
# Trivy suffered a supply-chain incident in March 2026 (malicious v0.69.4
# release published with matching checksums), so checksum verification alone
# cannot protect a floating-latest install. Bumping this pin is an explicit,
# reviewed change — update the README Supply chain table in the same PR
# (see CLAUDE.md). The CVE *database* Trivy consults still auto-updates
# independently of the binary version, so scan results stay current.
_TRIVY_PIN = "0.76.2"


def _lock_acquire(f, wait: bool) -> bool:
    """Take an exclusive lock on open file `f`; False if busy and not waiting."""
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)  # the locked byte range is relative to the position
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if not wait:
                return False
            time.sleep(0.25)


@contextlib.contextmanager
def _file_lock(path: str, wait: bool = True):
    """Cross-process lock; yields whether it was taken. The OS drops it when the
    file closes or the holder dies, so it cannot go stale. The file itself is
    never deleted: a later process would then lock a different inode."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a+b") as f:
        yield _lock_acquire(f, wait)


def _hash_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch_trivy_checksums(version: str) -> dict[str, str]:
    """Download Trivy's published `trivy_X.Y.Z_checksums.txt` and return a
    {archive_filename: sha256_hex} map. Raises on any failure — callers
    treat that as 'refuse to install' rather than fall back to unverified
    download."""
    url = (
        f"https://github.com/aquasecurity/trivy/releases/download/"
        f"v{version}/trivy_{version}_checksums.txt"
    )
    with urllib.request.urlopen(url, timeout=30) as resp:
        body = resp.read(64 * 1024).decode("utf-8", errors="replace")
    checksums: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0].lower()):
            checksums[parts[-1]] = parts[0].lower()
    if not checksums:
        raise RuntimeError("checksums file present but empty / unparseable")
    return checksums


class _TrivyDownloadTimeout(RuntimeError):
    """Wall-clock budget for the download ran out. Distinct from a transport
    failure: the download was working, there just wasn't time for it here."""


def _download_trivy_attempt(url: str, dest_path: str, resume_from: int,
                            deadline, budget_sec, progress) -> tuple[int, int]:
    """One HTTP attempt. Appends from `resume_from` when the server honours a
    Range request. Returns `(total_written, content_total)`."""
    headers = {}
    if resume_from:
        headers["Range"] = f"bytes={resume_from}-"
    req = urllib.request.Request(url, headers=headers)

    with urllib.request.urlopen(req, timeout=_TRIVY_SOCKET_TIMEOUT_SEC) as resp:
        # A server may ignore Range and send the whole body with 200. Appending
        # then would splice the file's first bytes in twice and fail the
        # checksum for a reason nobody could diagnose, so restart cleanly.
        partial = resp.status == 206
        written = resume_from if partial else 0
        mode = "ab" if partial else "wb"
        try:
            length = int(resp.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        total = (written + length) if partial else length

        next_tick = written
        with open(dest_path, mode) as out:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise _TrivyDownloadTimeout(
                        f"download exceeded {budget_sec:.0f}s "
                        f"({written / 1048576:.0f} MB of ~48 MB fetched)"
                    )
                chunk = resp.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > _TRIVY_DOWNLOAD_MAX_BYTES:
                    raise RuntimeError(
                        f"Trivy archive exceeds {_TRIVY_DOWNLOAD_MAX_BYTES} bytes"
                    )
                out.write(chunk)
                # Report every 4 MB. A 48 MB download with no output reads as
                # a hang, and a user who ctrl-Cs a working install is worse off
                # than one who waits.
                if progress is not None and written >= next_tick:
                    progress(written, total)
                    next_tick = written + 4 * 1024 * 1024
    return written, total


def _download_trivy_archive(url: str, dest_path: str, budget_sec: float | None = None,
                            progress=None) -> int:
    """Stream-download the Trivy archive, resuming and retrying on a dropped
    connection, under a socket timeout, a wall-clock budget and a byte cap.

    A user's install died at 28 MB of 49 with the transfer visibly progressing:
    the link dropped, and with no resume the next attempt would restart from
    zero and likely die again around the same place. So a transient failure now
    retries with `Range: bytes=N-`, keeping what already landed.

    Resuming is safe precisely because the assembled file is SHA-256 verified
    against Trivy's published checksum afterwards — a spliced or corrupted
    resume cannot pass that, and we refuse to install on mismatch.

    The byte cap defends against a malicious redirect into a huge blob. The
    wall-clock budget is separate and equally necessary: `urlopen(timeout=…)`
    bounds how long one read may stall, not how long the transfer may take, so
    a slow-but-steady link would otherwise hold an MCP tool call open forever.
    It spans every attempt, so retrying cannot extend the ceiling.

    Returns bytes_written. Raises `_TrivyDownloadTimeout` if the budget runs
    out, or the last underlying error once retries are exhausted."""
    deadline = (time.monotonic() + budget_sec) if budget_sec else None
    # A partial file left by an earlier, interrupted run is resumed too.
    resume_from = os.path.getsize(dest_path) if os.path.exists(dest_path) else 0
    last_error = None

    for attempt in range(_TRIVY_DOWNLOAD_ATTEMPTS):
        try:
            written, total = _download_trivy_attempt(
                url, dest_path, resume_from, deadline, budget_sec, progress)
            if progress is not None:
                progress(written, total or written)
            return written
        except _TrivyDownloadTimeout:
            raise                      # budget is a ceiling, not a retryable error
        except Exception as e:
            if resume_from and getattr(e, "code", None) == 416:
                return resume_from     # nothing left to fetch; the checksum decides
            last_error = e
            # Resume from whatever actually reached disk, not from what we
            # think we wrote — a partial final write would otherwise offset
            # every subsequent byte.
            resume_from = os.path.getsize(dest_path) if os.path.exists(dest_path) else 0
            if attempt == _TRIVY_DOWNLOAD_ATTEMPTS - 1:
                break
            if deadline is not None and time.monotonic() >= deadline:
                break
            if progress is not None and resume_from:
                progress(resume_from, 0)
            time.sleep(min(2 ** attempt, 8))

    raise RuntimeError(
        f"{type(last_error).__name__}: {last_error} "
        f"(gave up after {_TRIVY_DOWNLOAD_ATTEMPTS} attempts, "
        f"{resume_from / 1048576:.0f} MB fetched)"
    )


def _asset_name() -> str:
    """The release archive for this machine. Raises RuntimeError if there is none."""
    machine = platform.machine().lower()
    x64, arm = machine in ("x86_64", "amd64"), machine in ("arm64", "aarch64")
    system = platform.system()
    if system in ("Darwin", "Linux") and (x64 or arm):
        os_name = "macOS" if system == "Darwin" else "Linux"
        return f"trivy_{_TRIVY_PIN}_{os_name}-{'64bit' if x64 else 'ARM64'}.tar.gz"
    if system == "Windows" and x64:
        return f"trivy_{_TRIVY_PIN}_windows-64bit.zip"
    raise RuntimeError(f"Trivy publishes no build for {system} {machine}")


def managed_ok() -> bool:
    """Is the copy in ~/.tomofound the pinned build, byte for byte as installed?

    Upstream publishes checksums for the archive only, so the receipt written at
    install time is the one record of what the extracted binary should be."""
    try:
        with open(RECEIPT, encoding="utf-8") as f:
            receipt = json.load(f)
        return (receipt["version"] == _TRIVY_PIN
                and receipt["binary_sha256"] == _hash_file_sha256(TOOLS_TRIVY))
    except (OSError, ValueError, KeyError, TypeError):
        return False


def find() -> str | None:
    """The user's own Trivy if there is one on PATH, else our verified copy."""
    return shutil.which("trivy") or (TOOLS_TRIVY if managed_ok() else None)


def install(progress=None, wait: bool = True) -> tuple[str | None, str | None]:
    """-> (path, None) or (None, why not). Replaces a managed copy that is off
    the pin, altered, or from before receipts existed. A Trivy on PATH is the
    user's and is left alone. With wait=False, gives up at once if another
    process is already installing."""
    if found := find():
        return found, None
    try:
        asset = _asset_name()
        with _file_lock(os.path.join(DATA_ROOT, "tools.lock"), wait) as locked:
            if not locked:
                return None, "being installed by another session"
            if managed_ok():  # someone else finished while we waited
                return TOOLS_TRIVY, None
            return _install_locked(asset, progress), None
    except _TrivyDownloadTimeout as e:
        return None, f"{e} — the next attempt resumes from there"
    except Exception as e:  # noqa: BLE001 — Trivy is optional; say why and go on
        return None, f"{type(e).__name__}: {e}"


def _install_locked(asset: str, progress) -> str:
    # Published checksum first: without it there is nothing to verify against,
    # and an unverified binary is worse than none.
    try:
        expected = _fetch_trivy_checksums(_TRIVY_PIN).get(asset)
    except Exception as e:
        raise RuntimeError(f"could not fetch Trivy's published checksums: {e}") from e
    if not expected:
        raise RuntimeError(f"Trivy's checksum file for {_TRIVY_PIN} does not list {asset}")

    os.makedirs(TOOLS_DIR, exist_ok=True)
    archive = os.path.join(TOOLS_DIR, asset + ".partial")  # kept on failure, to resume
    url = f"https://github.com/aquasecurity/trivy/releases/download/v{_TRIVY_PIN}/{asset}"
    _download_trivy_archive(url, archive, budget_sec=_TRIVY_DOWNLOAD_BUDGET_SEC, progress=progress)
    actual = _hash_file_sha256(archive)
    if actual != expected:
        os.unlink(archive)
        raise RuntimeError(
            f"SHA-256 MISMATCH — refusing to install. Expected {expected[:16]}…, got {actual[:16]}…. "
            "This is corruption in transit or a proxy serving different bytes.")

    fresh = TOOLS_TRIVY + ".new"
    with contextlib.ExitStack() as stack:
        if asset.endswith(".zip"):
            src = stack.enter_context(zipfile.ZipFile(archive)).open("trivy.exe")
        else:
            src = stack.enter_context(tarfile.open(archive, "r:gz")).extractfile("trivy")
        with open(fresh, "wb") as out:
            shutil.copyfileobj(src, out)
    os.chmod(fresh, 0o755)
    receipt = {
        "version": _TRIVY_PIN,
        "binary_sha256": _hash_file_sha256(fresh),
        "archive": asset,
        "archive_sha256": actual,
        "installed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "installed_by": "tomofound",
    }
    os.replace(fresh, TOOLS_TRIVY)
    with open(RECEIPT, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)
    os.unlink(archive)
    return TOOLS_TRIVY


def status() -> dict:
    """What the report header says about Trivy."""
    path = find()
    if not path:
        return {"available": False}
    info = {"available": True, "managed": path == TOOLS_TRIVY, "version": _TRIVY_PIN}
    if not info["managed"]:
        try:
            out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"^Version:\s*(\S+)", out, re.MULTILINE)
            info["version"] = m.group(1) if m else "unknown"
        except (OSError, subprocess.SubprocessError):
            info["version"] = "unknown"
    return info


# Where Trivy by default does not look for secrets, because documentation and
# tests hold sample keys: its rule -> the path. A skill IS Markdown, so
# tomofound looks there too, but what it finds is a lead for the reviewer.
_QUIET_PLACES = {"markdown": r"\.md$", "tests": r"(?i)/test|-test|_test|\.test", "examples": "example",
                 "vendor": "/vendor/", "locale-dir": "/locales?/"}


def run(trivy: str, root: str, with_vulns: bool, timeout: float = 300) -> list:
    """Scan `root`; canonical findings with absolute paths. Raises RuntimeError
    when Trivy did not finish — an empty list always means it looked and found nothing."""
    # Trivy reads trivy.yaml, .trivyignore and trivy-secret.yaml from the current
    # directory, which may be the very thing being checked. So it runs in one of ours.
    with tempfile.TemporaryDirectory(prefix="tomofound-trivy-") as cwd:
        # A random name: Trivy skips scanned files called the same as its config.
        config = os.path.join(cwd, f"{secrets.token_hex(8)}.yaml")
        with open(config, "w", encoding="utf-8") as f:
            f.write("disable-allow-rules: [" + ", ".join(_QUIET_PLACES) + "]\n")
        cmd = [trivy, "fs", "--scanners", "vuln,secret" if with_vulns else "secret",
               "--skip-dirs", "**/node_modules", "--skip-dirs", "**/.venv", "--secret-config", config,
               "--format", "json", "--quiet", os.path.realpath(root)]
        # Without these Trivy reports usage to its maker and asks for its latest version.
        env = {**os.environ, "TRIVY_DISABLE_TELEMETRY": "true", "TRIVY_SKIP_VERSION_CHECK": "true"}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                  encoding="utf-8", errors="replace", cwd=cwd, env=env)
        except subprocess.TimeoutExpired as e:
            raise RuntimeError(f"Trivy did not finish within {timeout:.0f}s") from e
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        raise RuntimeError(f"Trivy failed: {lines[-1][:200] if lines else 'no message'}")
    findings = normalize_trivy(json.loads(proc.stdout or "{}"))
    for f in findings:
        if f["category"] == "SECRET_LEAKAGE" and any(re.search(p, "/" + f["file"]) for p in _QUIET_PLACES.values()):
            f["lead"] = True
        # `root` may be a link; the finding belongs to the path the scan knows.
        f["file"] = os.path.normpath(os.path.join(root, f["file"])) if os.path.isdir(root) else root
    return findings


_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "low"}
_ORDER = ["critical", "high", "medium", "low"]


def normalize_trivy(results: dict) -> list:
    """Trivy's JSON as findings. All CVEs of one package version become one
    finding: the fix is a single upgrade, and thirty lines of it hide the rest."""
    findings = []
    for r in results.get("Results") or []:
        target = r.get("Target") or ""
        packages = {}
        for v in r.get("Vulnerabilities") or []:
            packages.setdefault((v.get("PkgName") or "", v.get("InstalledVersion") or ""), []).append(v)
        for (name, version), vulns in packages.items():
            vulns.sort(key=lambda v: (_ORDER.index(_SEVERITY.get(v.get("Severity"), "medium")),
                                      v.get("VulnerabilityID") or ""))
            worst, ids = vulns[0], [v.get("VulnerabilityID") or "?" for v in vulns]
            fixed = worst.get("FixedVersion")
            more = f" (+{len(ids) - 5} more)" if len(ids) > 5 else ""
            findings.append({
                "rule": f"cve:{name}@{version}",
                "category": "SUPPLY_CHAIN",
                "severity": _SEVERITY.get(worst.get("Severity"), "medium"),
                "file": target,
                "line": 0,
                "description": f"{name} {version} has {len(ids)} known "
                               f"{'vulnerability' if len(ids) == 1 else 'vulnerabilities'}: "
                               f"{', '.join(ids[:5])}{more}. {(worst.get('Title') or '')[:120]}".strip(),
                "snippet": f"fixed in {fixed}" if fixed else "no fixed version published",
                "detected_by": "Trivy",
            })
        for s in r.get("Secrets") or []:
            findings.append({
                "rule": f"secret:{s.get('RuleID') or 'unknown'}",
                "category": "SECRET_LEAKAGE",
                "severity": _SEVERITY.get(s.get("Severity"), "high"),
                "file": target,
                "line": s.get("StartLine") or 0,
                "description": f"Credential stored in plain text: {s.get('Title') or s.get('RuleID') or 'secret'}",
                "snippet": (s.get("Match") or "").strip()[:200],  # Trivy masks the value itself
                "detected_by": "Trivy",
            })
    return findings
