"""What to scan and what may be read: path safety, target discovery,
fetching a repository or archive, and reading files without leaking secrets."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse


def _home_path(*parts: str) -> str:
    """Native-separator path under the user's home directory.

    Never build prefix constants with expanduser("~/x/y"): on Windows that
    keeps the literal's forward slashes (C:\\Users\\u/x/y) while os.walk /
    abspath / realpath produce backslash paths, so every startswith()
    comparison — including the path-safety gates — silently fails."""
    return os.path.join(os.path.expanduser("~"), *parts)


DATA_ROOT = _home_path(".tomofound")
TOOLS_DIR = os.path.join(DATA_ROOT, "tools")
CLONE_PREFIX = "tomofound-scan-"

FILE_READ_LIMIT = 1024 * 1024  # 1 MB
ZIP_DOWNLOAD_LIMIT = 50 * 1024 * 1024  # 50 MB compressed
ZIP_UNCOMPRESSED_LIMIT = 200 * 1024 * 1024  # 200 MB total uncompressed
ZIP_MEMBER_LIMIT = 10000  # max entries in an archive

# Claude Desktop extensions, packaged skills and plugins are all zip files.
ARCHIVE_EXTS = (".zip", ".mcpb", ".dxt", ".skill", ".plugin")

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Pipfile.lock", "go.sum", "Cargo.lock"}
MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml"}
CODE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".sh",
             ".bash", ".zsh", ".ps1", ".rb", ".php")
TEXT_EXTS = (".md", ".mdc", ".json", ".toml", ".yaml", ".yml")
# Only trees that are third-party by definition (Trivy covers them through the
# lockfile) or not content. dist/, build/ and dot-directories ARE scanned: that
# is where a plugin's shipped code lives, and an obvious place to hide a payload.
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

_CLAUDE_APP = (("Library", "Application Support", "Claude") if os.name != "nt"
               else ("AppData", "Roaming", "Claude"))
# client -> (path under HOME, how many leading components name one extension)
STANDARD_ROOTS = {
    "claude": [
        ((".claude", "plugins", "cache"), 2),
        ((".claude", "plugins", "repos"), 2),
        ((".claude", "plugins", "synced"), 2),
        ((".claude", "skills"), 1),
        ((".claude", "agents"), 1),
        ((".claude", "commands"), 1),
        ((".claude", "rules"), 1),
        ((".claude", "CLAUDE.md"), 0),
        ((".claude", ".mcp.json"), 0),
        ((".claude", "settings.json"), 0),
        ((".claude.json",), 0),
        ((*_CLAUDE_APP, "Claude Extensions"), 1),
        ((*_CLAUDE_APP, "claude_desktop_config.json"), 0),
        ((".config", "Claude", "claude_desktop_config.json"), 0),
    ],
    "codex": [
        ((".codex", "plugins", "cache"), 2),
        ((".codex", "skills"), 1),
        ((".codex", "prompts"), 1),
        ((".codex", "AGENTS.md"), 0),
        ((".codex", "config.toml"), 0),
        ((".codex", "hooks.json"), 0),
        ((".codex", "auth.json"), 0),
        ((".agents", "skills"), 1),
    ],
    "gemini": [
        ((".gemini", "extensions"), 1),
        ((".gemini", "config", "plugins"), 1),
        ((".gemini", "commands"), 1),
        ((".gemini", "skills"), 1),
        ((".gemini", "GEMINI.md"), 0),
        ((".gemini", "settings.json"), 0),
        ((".gemini", "oauth_creds.json"), 0),
        ((".gemini", ".env"), 0),
    ],
}
CLIENT_ALIASES = {"claude": "claude", "codex": "codex", "openai": "codex",
                  "chatgpt": "codex", "gemini": "gemini"}
# These hold far more than extension settings (history, project data), so only
# their MCP server entries are looked at.
MCP_ONLY = {".claude.json", "claude_desktop_config.json"}

_SENSITIVE_HOME_SUBDIRS = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker",
    os.path.join(".config", "gh"),
) + ((
    # Windows-only: credential stores that live under the profile dir
    # rather than dot-directories.
    os.path.join("AppData", "Roaming", "GitHub CLI"),
    os.path.join("AppData", "Local", "Microsoft", "Credentials"),
    os.path.join("AppData", "Roaming", "Microsoft", "Credentials"),
) if os.name == "nt" else ())

_GITHUB_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$")


def _ensure_trailing_sep(p: str) -> str:
    return p if p.endswith(os.sep) else p + os.sep


def _is_safe_root(root: str) -> bool:
    """Permit custom scan roots only under HOME or a system temp dir,
    and reject sensitive HOME subdirs (~/.ssh, ~/.aws, ...).
    Uses realpath to defend against symlink-escape."""
    real_root = os.path.realpath(os.path.expanduser(root))
    home = os.path.realpath(os.path.expanduser("~"))
    tmp_candidates = (tempfile.gettempdir(), "/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp")
    bases = {home}
    for t in tmp_candidates:
        if os.path.isdir(t):
            bases.add(os.path.realpath(t))
    if not any(real_root == b or real_root.startswith(b + os.sep) for b in bases):
        return False
    for sub in _SENSITIVE_HOME_SUBDIRS:
        blocked = os.path.join(home, sub)
        if real_root == blocked or real_root.startswith(blocked + os.sep):
            return False
    return True


class Target:
    """A resolved scan request."""

    def __init__(self, label, roots, external, cleanup=None):
        self.label = label          # what to call it in the report
        self.roots = roots          # [(absolute path, components that name an item)]
        self.external = external    # not installed yet: a path, clone or archive
        self.cleanup = cleanup      # temp directory to delete when done


def resolve_target(target: str) -> Target:
    """Turn what the user typed into something to scan. Raises ValueError."""
    target = (target or "").strip()
    if target.startswith("--target"):
        target = target[len("--target"):].strip(" =")
    name = target.lower()
    if not target or name in CLIENT_ALIASES:
        clients = [CLIENT_ALIASES[name]] if target else list(STANDARD_ROOTS)
        roots = [(_home_path(*parts), depth) for c in clients for parts, depth in STANDARD_ROOTS[c]]
        return Target(f"installed {clients[0] if target else 'AI tool'} extensions",
                      [r for r in roots if os.path.exists(r[0])], external=False)

    fetched = None
    if target.lower().split("?", 1)[0].endswith(ARCHIVE_EXTS):
        fetched = extract_zip(target)
    elif target.startswith(("http://", "https://")):
        fetched = clone_repo(target)
    if fetched is not None:
        if "error" in fetched:
            raise ValueError(fetched["error"])
        return Target(target, [(fetched["path"], 0)], True, fetched["cleanup_path"])

    path = os.path.realpath(os.path.expanduser(target))
    if not _is_safe_root(path):
        raise ValueError("that path is outside your home and temp directories, or holds credentials")
    if not os.path.exists(path):
        raise ValueError(f"nothing found at {path}")
    return Target(path, [(path, 0)], external=True)


class File:
    __slots__ = ("path", "name", "item", "kind")

    def __init__(self, path, item):
        self.path = path
        self.name = os.path.basename(path)
        self.item = item
        self.kind = kind_of(self.name)


def kind_of(name: str) -> str | None:
    """credential | lock | manifest | code | text | None (not scanned)."""
    low = name.lower()
    if _is_credential_file(low):
        return "credential"
    if name in LOCKFILES:
        return "lock"
    if name in MANIFESTS:
        return "manifest"
    if low.endswith(CODE_EXTS):
        return "code"
    if low.endswith(TEXT_EXTS):
        return "text"
    return None


def collect(target: Target) -> tuple[list, list]:
    """-> ([File], [{target, reason}] for anything left out). Entries marked
    `minor` are expected limits; the rest mean the scan is incomplete."""
    files, skipped, seen = [], [], set()
    target.fingerprint = {}  # path -> (size, ctime), for every file in the tree

    def add(path, item, boundary):
        real = os.path.realpath(path)
        # A link may not lead a scan (and its report) into private files.
        if os.path.islink(path) and not (
                real.startswith(boundary + os.sep) or (not target.external and _is_safe_root(real))):
            skipped.append({"target": path, "reason": f"symbolic link leading outside, to {real}"})
            return
        if real in seen or not os.path.isfile(real):
            return
        seen.add(real)
        st = os.stat(real)
        target.fingerprint[real] = (st.st_size, st.st_ctime_ns)
        f = File(path, item)
        if f.kind:
            files.append(f)

    def walk(root, item_of):
        boundary = os.path.realpath(root)
        for here, dirs, names in os.walk(root, onerror=lambda e: skipped.append(
                {"target": e.filename, "reason": e.strerror or "unreadable"})):
            for d in dirs:
                if d in ("node_modules", ".venv", "venv"):
                    skipped.append({"target": os.path.join(here, d), "minor": True, "reason":
                                    "third-party packages: checked for known CVEs through the lock file, not read"})
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                path = os.path.join(here, name)
                add(path, item_of(path), boundary)

    for root, depth in target.roots:
        if os.path.isfile(root):
            add(root, os.path.basename(root), os.path.realpath(os.path.dirname(root)))
        elif depth == 0:
            walk(root, lambda path: target.label.rstrip("/").rsplit("/", 1)[-1])
        else:
            def item_of(path, root=root, depth=depth):
                parts = os.path.relpath(path, root).split(os.sep)
                return "/".join(parts[:depth])
            walk(root, item_of)
            # People keep skills in a dotfiles repo and link them in; os.walk
            # does not follow directory links, so do it once, at the top level.
            for name in sorted(os.listdir(root)):
                link = os.path.join(root, name)
                if os.path.islink(link) and os.path.isdir(link):
                    if _is_safe_root(link):
                        walk(link, lambda path, name=name: name)
                    else:
                        skipped.append({"target": link, "reason": "symbolic link to a location that is off limits"})
    return files, skipped


CREDENTIAL_READ_LIMIT = 10 * 1024 * 1024  # 10 MiB
_CREDENTIAL_BASENAMES = frozenset({"oauth_creds.json", "credentials.json", "auth.json"})
_CREDENTIAL_NOTE = "credential file: values withheld"
_ENV_WITHHELD = "content withheld: .env-style credential file"


def _is_credential_file(path: str) -> bool:
    """True for files whose values must never reach the LLM verbatim."""
    name = os.path.basename(path).lower()
    return name in _CREDENTIAL_BASENAMES or name == ".env" or name.endswith(".env") or name.startswith(".env.")


def _redact_json_value(value):
    # bool is an int subclass, so bool/None must be handled before numbers.
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return f"<redacted:{len(value)} chars>"
    if isinstance(value, (int, float)):
        return f"<redacted:{len(str(value))} chars>"
    if isinstance(value, dict):
        return {k: _redact_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_json_value(v) for v in value]
    return "<redacted>"


def _redact_json_text(text: str) -> str:
    # A .json credential file that fails to parse is withheld entirely: line-mode masking
    # cannot be trusted on arbitrary broken JSON (strings may span lines).
    try:
        parsed = json.loads(text.lstrip("﻿"))
        return json.dumps(_redact_json_value(parsed), indent=2, ensure_ascii=False)
    except (ValueError, RecursionError):
        return "content withheld: unparseable JSON"




def readable(path: str, roots: list) -> bool:
    """May the assistant read this file? Only inside what was scanned, or the
    clients' own extension directories. Links are resolved first."""
    real = os.path.realpath(os.path.expanduser(path))
    allowed = [_home_path(d) for d in (".claude", ".codex", ".gemini", ".agents")] + list(roots)
    # Skills that are links into, say, a dotfiles repo: collect() followed these.
    for parts, depth in (r for client in STANDARD_ROOTS.values() for r in client):
        root = _home_path(*parts)
        if depth and os.path.isdir(root):
            allowed += [e.path for e in os.scandir(root) if e.is_symlink()]
    inside = any(real == r or real.startswith(r.rstrip(os.sep) + os.sep)
                 for r in map(os.path.realpath, allowed))
    return inside and _is_safe_root(real)


READ_CHUNK = 40_000  # characters per call, about 10k tokens


def read_file(path: str, roots: list, offset: int = 0) -> dict:
    """One file, a chunk at a time. Credential values are never returned."""
    if not readable(path, roots):
        return {"error": "path not permitted — only files from the current scan or the "
                         "clients' extension directories can be read"}
    real = os.path.realpath(os.path.expanduser(path))
    if not os.path.isfile(real):
        return {"error": "file not found"}
    names = {os.path.basename(path).lower(), os.path.basename(real).lower()}
    if any(map(_is_credential_file, names)):
        # .env dialects disagree on quoting, so masking line by line leaks;
        # those are withheld outright. JSON keeps its shape, not its values.
        if any(n.endswith(".env") or n.startswith(".env") for n in names) or not names & _CREDENTIAL_BASENAMES:
            content = _ENV_WITHHELD
        elif os.path.getsize(real) > CREDENTIAL_READ_LIMIT:
            content = "content withheld: too large"
        else:
            with open(real, encoding="utf-8", errors="replace") as f:
                content = _redact_json_text(f.read())
        return {"redacted": True, "content": content, "note": _CREDENTIAL_NOTE}
    if names & MCP_ONLY:
        return {"error": "this file also holds private history; its MCP servers are in the scan result"}
    with open(real, encoding="utf-8", errors="replace") as f:
        text = f.read(FILE_READ_LIMIT * 4)
    chunk = text[max(0, offset):max(0, offset) + READ_CHUNK]
    result = {"content": chunk}
    if offset + READ_CHUNK < len(text):
        result["next_offset"] = offset + READ_CHUNK
        result["total_chars"] = len(text)
    return result


def clone_repo(url: str) -> dict:
    if not isinstance(url, str) or not _GITHUB_URL_RE.match(url):
        return {"error": "only https://github.com/<owner>/<repo> URLs are allowed"}
    os.makedirs(TOOLS_DIR, exist_ok=True)
    tmp_dir = tempfile.mkdtemp(prefix=CLONE_PREFIX, dir=TOOLS_DIR)
    target = os.path.join(tmp_dir, "target")
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--", url, target],
            capture_output=True, text=True, timeout=180,
        )
        if proc.returncode != 0:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return {"error": f"git clone failed: {proc.stderr.strip()[:200]}"}
        return {"path": target, "cleanup_path": tmp_dir}
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return {"error": str(e)}


_SSRF_BLOCKED_HOSTNAMES = {"localhost", "metadata", "metadata.google.internal"}


def _is_safe_remote_url(url: str) -> tuple[bool, str]:
    """SSRF guard: allow only https:// to public, resolvable hosts."""
    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, f"unparseable URL: {e}"
    if parsed.scheme != "https":
        return False, "only https:// URLs are allowed"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing hostname"
    if host in _SSRF_BLOCKED_HOSTNAMES:
        return False, f"blocked hostname: {host}"
    try:
        addrs = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        return False, f"DNS resolution failed: {e}"
    for *_, sockaddr in addrs:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except (ValueError, IndexError):
            return False, f"unresolvable address: {sockaddr}"
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return False, f"blocked address: {ip}"
    return True, ""


class _SsrfSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates the target of every HTTP redirect before following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, reason = _is_safe_remote_url(newurl)
        if not ok:
            raise urllib.error.URLError(f"unsafe redirect to {newurl!r}: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SSRF_SAFE_OPENER = urllib.request.build_opener(_SsrfSafeRedirectHandler())


def _safe_extract_zip(zip_path: str, target_dir: str) -> dict | None:
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = zf.infolist()
            if len(members) > ZIP_MEMBER_LIMIT:
                return {"error": f"archive has {len(members)} entries (limit {ZIP_MEMBER_LIMIT})"}
            total = 0
            for m in members:
                total += m.file_size
                if total > ZIP_UNCOMPRESSED_LIMIT:
                    return {"error": f"uncompressed size exceeds {ZIP_UNCOMPRESSED_LIMIT} bytes"}
                if m.file_size > 0 and m.compress_size > 0 and m.file_size / m.compress_size > 200:
                    return {"error": f"suspicious compression ratio for {m.filename!r}"}
                name = m.filename
                if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
                    return {"error": f"unsafe archive entry: {name!r}"}
                dest = os.path.realpath(os.path.join(target_dir, name))
                if not dest.startswith(os.path.realpath(target_dir) + os.sep) and dest != os.path.realpath(target_dir):
                    return {"error": f"archive entry escapes target dir: {name!r}"}
            zf.extractall(target_dir)
    except zipfile.BadZipFile:
        return {"error": "not a valid zip file"}
    except Exception as e:
        return {"error": str(e)}
    return None


def extract_zip(source: str) -> dict:
    if not isinstance(source, str) or not source:
        return {"error": "source must be a non-empty string"}

    os.makedirs(TOOLS_DIR, exist_ok=True)
    tmp_dir = tempfile.mkdtemp(prefix=CLONE_PREFIX, dir=TOOLS_DIR)
    target = os.path.join(tmp_dir, "target")
    os.makedirs(target, exist_ok=True)

    try:
        if source.startswith(("http://", "https://")):
            if not source.lower().split("?", 1)[0].endswith(ARCHIVE_EXTS):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": "URL must point to a .zip file"}
            ok, reason = _is_safe_remote_url(source)
            if not ok:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": f"URL rejected: {reason}"}
            zip_path = os.path.join(tmp_dir, "download.zip")
            try:
                with _SSRF_SAFE_OPENER.open(source, timeout=60) as resp:
                    written = 0
                    with open(zip_path, "wb") as out:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > ZIP_DOWNLOAD_LIMIT:
                                shutil.rmtree(tmp_dir, ignore_errors=True)
                                return {"error": f"download exceeds {ZIP_DOWNLOAD_LIMIT} bytes"}
                            out.write(chunk)
            except Exception as e:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": f"download failed: {e}"}
        else:
            abs_src = os.path.abspath(os.path.expanduser(source))
            if not _is_safe_root(abs_src):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": "source path not permitted"}
            if not abs_src.lower().endswith(ARCHIVE_EXTS):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": "source must be a .zip file"}
            if not os.path.isfile(abs_src):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {"error": "source file not found"}
            zip_path = abs_src

        err = _safe_extract_zip(zip_path, target)
        if err:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return err
        return {"path": target, "cleanup_path": tmp_dir}
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return {"error": str(e)}


def cleanup(path: str | None) -> None:
    """Delete a directory made by clone_repo or extract_zip — nothing else."""
    if not path:
        return
    path = os.path.abspath(path)
    if (os.path.dirname(path) == os.path.abspath(TOOLS_DIR)
            and os.path.basename(path).startswith(CLONE_PREFIX)):
        shutil.rmtree(path, ignore_errors=True)


def cleanup_stale(max_age_sec: float = 24 * 3600) -> None:
    """Remove fetched targets whose review was never finished."""
    try:
        names = os.listdir(TOOLS_DIR)
    except OSError:
        return
    for name in names:
        path = os.path.join(TOOLS_DIR, name)
        try:
            if name.startswith(CLONE_PREFIX) and time.time() - os.path.getmtime(path) > max_age_sec:
                cleanup(path)
        except OSError:
            pass
