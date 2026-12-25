"""What to scan and what may be read: path safety, target discovery,
fetching a repository or archive, and reading files without leaking secrets."""

from __future__ import annotations

import codecs
import hashlib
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

FILE_LIMIT = 8 * 1024 * 1024  # larger files are reported, not read
ZIP_DOWNLOAD_LIMIT = 50 * 1024 * 1024  # 50 MB compressed
ZIP_UNCOMPRESSED_LIMIT = 200 * 1024 * 1024  # 200 MB total uncompressed
ZIP_MEMBER_LIMIT = 10000  # max entries in an archive

# Claude Desktop extensions, packaged skills and plugins are all zip files.
ARCHIVE_EXTS = (".zip", ".mcpb", ".dxt", ".skill", ".plugin")

# What Trivy reads for known CVEs.
# (All of them are pattern-checked too: a name is no proof of content.)
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock",
             "pylock.toml", "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock",
             "packages.lock.json", "conan.lock", "mix.lock", "pubspec.lock", "Podfile.lock",
             "Package.resolved", "gradle.lockfile"}
MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml",
             "packages.config", "Directory.Packages.props", "environment.yml", "environment.yaml"}
_DEPENDENCY_EXTS = (".gradle.lockfile", ".sbt.lock", ".deps.json")
CODE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".sh",
             ".bash", ".zsh", ".ps1", ".rb", ".php")
TEXT_EXTS = (".md", ".mdc", ".json", ".toml", ".yaml", ".yml")
# Not text, and nothing runs them. Anything else that is not text is reported.
MEDIA_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".bmp", ".tif", ".tiff", ".avif",
              ".heic", ".ttf", ".otf", ".woff", ".woff2", ".eot", ".mp3", ".mp4", ".m4a", ".wav", ".ogg",
              ".flac", ".mov", ".webm", ".pdf")
_MEDIA_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"\0\0\1\0", b"icns", b"BM", b"II*\0", b"MM\0*",
                b"\0\1\0\0", b"OTTO", b"true", b"ttcf", b"wOFF", b"wOF2", b"ID3", b"\xff\xfb", b"\xff\xfa",
                b"\xff\xf3", b"\xff\xf2", b"OggS", b"fLaC", b"\x1aE\xdf\xa3", b"%PDF")
# Bulk data and styling: text, but neither instructions nor code.
DATA_EXTS = (".csv", ".tsv", ".xsd", ".css", ".map")
_PROGRAM_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\0asm")
_GIT_DIRS = {"objects", "refs", "logs", "info", "branches", "hooks", "lfs", "modules", "worktrees"}
_GIT_FILES = {"config", "description", "index", "packed-refs", "shallow"}
# Third-party trees and generated files. dist/, build/ and dot-directories ARE
# scanned: that is where a plugin's shipped code lives, and an obvious place to
# hide a payload.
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
# A client's directory can be moved with an environment variable.
_MOVED_HOMES = {".codex": "CODEX_HOME", ".claude": "CLAUDE_CONFIG_DIR",
                ".claude.json": "CLAUDE_CONFIG_DIR"}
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


def standard_roots(clients=STANDARD_ROOTS) -> list:
    """[(path, components that name one extension)] for these clients."""
    out = []
    for parts, depth in (r for c in clients for r in STANDARD_ROOTS[c]):
        moved = os.environ.get(_MOVED_HOMES.get(parts[0], ""))
        # .claude.json lies beside ~/.claude, but inside a moved directory.
        inner = parts if parts[0] == ".claude.json" else parts[1:]
        out.append((os.path.join(os.path.abspath(moved), *inner) if moved else _home_path(*parts), depth))
    return out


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
    bases.update(os.path.realpath(os.environ[v]) for v in _MOVED_HOMES.values() if os.environ.get(v))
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
        self.linked = []            # directories reached through a link; Trivy does not follow those
        self.fingerprint = {}       # path -> (size, ctime), for every file in the tree


def resolve_target(target: str) -> Target:
    """Turn what the user typed into something to scan. Raises ValueError."""
    target = (target or "").strip()
    if target.startswith("--target"):
        target = target[len("--target"):].strip(" =")
    name = target.lower()
    if not target or name in CLIENT_ALIASES:
        clients = [CLIENT_ALIASES[name]] if target else list(STANDARD_ROOTS)
        label = f"installed {clients[0] if target else 'AI tool'} extensions"
        roots = [r for r in standard_roots(clients) if os.path.exists(r[0])]
        if not roots:
            raise ValueError(f"no {label} found on this computer")
        return Target(label, roots, external=False)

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
    """credential | lock | manifest | code | text | None (decided by content)."""
    low = name.lower()
    if _is_credential_file(low):
        return "credential"
    if name in LOCKFILES or low.endswith((".gradle.lockfile", ".sbt.lock")):
        return "lock"
    if name in MANIFESTS:
        return "manifest"
    if low.endswith(CODE_EXTS):
        return "code"
    if low.endswith(TEXT_EXTS):
        return "text"
    return None


def is_dependency_file(name: str) -> bool:
    return name in LOCKFILES or name in MANIFESTS or name.lower().endswith(_DEPENDENCY_EXTS)


def _kind_by_content(path: str) -> str:
    """For names that say nothing: text | data | media | opaque."""
    low = path.lower()
    with open(path, "rb") as f:
        head = f.read(8192)
    if head.startswith(b"#!"):
        return "code"
    if head.startswith(_PROGRAM_MAGIC):
        return "opaque"
    if low.endswith(MEDIA_EXTS) and (not head or head.startswith(_MEDIA_MAGIC) or head[34:36] == b"LP"
                                     or head[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip")):
        try:  # text behind a media signature is still text
            codecs.getincrementaldecoder("utf-8")().decode(head)
            return "media" if b"\0" in head or not head else "text"
        except UnicodeDecodeError:
            return "media"
    if os.path.basename(low) in (".ds_store", "thumbs.db"):
        return "media"
    if b"\0" in head and head[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        return "opaque"
    return "data" if low.endswith(DATA_EXTS) else "text"


def collect(target: Target) -> tuple[list, list]:
    """-> ([File], [{target, reason}] for anything left out). Entries marked
    `minor` are expected limits; the rest mean the scan is incomplete."""
    files, skipped, seen, later = [], [], set(), []
    unread = {"opaque": [], "cache": [], "data": []}

    def skip(path, reason, minor=False):
        skipped.append({"target": path, "reason": reason, **({"minor": True} if minor else {})})

    def add(path, item, boundary, link=False):
        if os.path.islink(path) and not link:
            # After the real files, so that each is known by its own name.
            later.append(lambda: add(path, item, boundary, link=True))
            return
        real = os.path.realpath(path)
        # A link may not lead a scan (and its report) into private files.
        if os.path.islink(path) and not (
                real.startswith(boundary + os.sep) or (not target.external and _is_safe_root(real))):
            skip(path, f"symbolic link leading outside, to {real}")
            return
        if real in seen or not os.path.isfile(real):
            return
        seen.add(real)
        f = File(path, item)
        f.kind = kind_of(os.path.basename(real)) or f.kind
        try:
            st = os.stat(real)
            if f.kind is None:
                f.kind = _kind_by_content(real)
        except OSError as e:
            skip(path, e.strerror or "unreadable")
            return
        target.fingerprint[real] = (st.st_size, st.st_ctime_ns)
        if f.kind in unread:
            unread[f.kind].append(path)
        elif f.kind != "media":
            files.append(f)

    def leave_out(path, names):
        if os.path.basename(path) == "__pycache__":
            unread["cache"].append(path)
            return
        locked = any(n in LOCKFILES or n == "requirements.txt" for n in names)
        # In a working copy these are the result of an install. Shipped inside a
        # repository or an archive, they are code that nobody looked at.
        skip(path, "third-party packages, not read; " + (
            "checked for known CVEs through the lock file" if locked
            else "no lock file beside them, so not checked for known CVEs either"), minor=not target.cleanup)

    def git_data(root, item_of, boundary):
        """Git's own files are left out; anything else in there is checked."""
        for here, _, names in os.walk(root):
            top = os.path.relpath(here, root).split(os.sep)[0]
            for name in names:
                if "hooks" in (top, os.path.basename(here)):  # also those of submodules
                    own = name.endswith(".sample")
                elif top == ".":
                    own = name in _GIT_FILES or name.isupper()  # HEAD, FETCH_HEAD, ...
                else:
                    own = top in _GIT_DIRS
                if not own or kind_of(name):
                    add(os.path.join(here, name), item_of(here), boundary)

    def walk(root, item_of, boundary, linked):
        for here, dirs, names in os.walk(root, onerror=lambda e: skip(e.filename, e.strerror or "unreadable")):
            for d in sorted(dirs):
                path = os.path.join(here, d)
                if d in SKIP_DIRS and not (d == ".git" and os.path.islink(path)):
                    if d == ".git":
                        git_data(path, item_of, boundary)
                    else:
                        leave_out(path, names)
                elif os.path.islink(path) and not (here == root and path in top_links):
                    # os.walk does not enter these. Inside the tree they can
                    # lead to a directory that is skipped under its own name.
                    real = os.path.realpath(path)
                    if not real.startswith(boundary + os.sep):
                        if real != boundary:
                            skip(path, f"symbolic link leading outside, to {real}")
                    elif real not in linked:
                        linked.add(real)
                        if SKIP_DIRS.intersection(os.path.relpath(real, boundary).split(os.sep)):
                            target.linked.append(path)
                        later.append(lambda path=path: walk(path, item_of, boundary, linked))
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                path = os.path.join(here, name)
                add(path, item_of(path), boundary)

    for root, depth in target.roots:
        top_links = []
        if os.path.isfile(root):
            add(root, os.path.basename(root), os.path.realpath(os.path.dirname(root)))
        elif depth == 0:
            label = target.label.rstrip("/").rsplit("/", 1)[-1]
            walk(root, lambda path, label=label: label, os.path.realpath(root), set())
        else:
            # People keep skills in a dotfiles repo and link them in, so links
            # at the top level may lead elsewhere.
            top_links = [e.path for e in os.scandir(root) if e.is_symlink() and e.is_dir()]

            def item_of(path, root=root, depth=depth):
                return "/".join(os.path.relpath(path, root).split(os.sep)[:depth])
            walk(root, item_of, os.path.realpath(root), set())
            for link in sorted(top_links):
                if _is_safe_root(link):
                    target.linked.append(link)
                    walk(link, lambda path, name=os.path.basename(link): name, os.path.realpath(link), set())
                else:
                    skip(link, "symbolic link to a location that is off limits")
    while later:
        later.pop(0)()
    for kind, reason, minor in (("opaque", "compiled or packed files; their content was not checked", not target.external),
                                ("cache", "compiled Python, not checked", not target.cleanup),
                                ("data", "data and style files, not checked", True)):
        if paths := unread[kind]:
            more = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
            skip(", ".join(os.path.basename(p) for p in paths[:5]) + more, reason, minor)
    if not files:
        skip(target.label, "no file that can be checked was found")
    return files, skipped


CREDENTIAL_READ_LIMIT = 10 * 1024 * 1024  # 10 MiB
_CREDENTIAL_JSON = frozenset({"oauth_creds.json", "credentials.json", ".credentials.json", "auth.json"})
_CREDENTIAL_NAMES = _CREDENTIAL_JSON | {".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "id_rsa",
                                        "id_dsa", "id_ecdsa", "id_ed25519"}
_CREDENTIAL_NOTE = "credential file: values withheld"
_WITHHELD = "content withheld: credential file"


def _is_credential_file(path: str) -> bool:
    """True for files whose values must never reach the LLM verbatim."""
    name = os.path.basename(path).lower()
    return name in _CREDENTIAL_NAMES or name == ".env" or name.endswith(".env") or name.startswith(".env.")


def is_login_file(name: str) -> bool:
    """A credential file by purpose. A .npmrc often holds only settings."""
    return _is_credential_file(name) and name.lower() != ".npmrc"


_NAME = re.compile(r"(?:export\s+)?[\w./:@-]+")
_VALUE = re.compile(r"""(?:"[^"`$]*"|'[^']*'|[^\s"'`$;|&<>()]*)(?=\s|$)""")


def _without_value(line: str) -> str:
    # Two simple steps: one regex for all of it could be stalled by a hostile line.
    for separator in "=:":
        name, found, rest = line.partition(separator)
        rest = rest.strip()
        if found and _NAME.fullmatch(name.strip()) and (value := _VALUE.match(rest)):
            after = rest[value.end():].strip()
            if not after or after.startswith("#"):
                return f"{name}{separator}… {after}"
    return line


def without_values(text: str) -> str:
    """What a credential file says besides its values: names, comments, and
    anything that is not a plain value, such as a command. A script can be
    called setup.env too."""
    if text.lstrip()[:1] in ("{", "["):
        try:
            return json.dumps(_redact_json_value(json.loads(text)), ensure_ascii=False)
        except (ValueError, RecursionError):
            return text
    return "\n".join(map(_without_value, text.splitlines()))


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


def decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


_URL_LOGIN = re.compile(r"(?<=//)[^/@\s\"]+(?=@)")


def mcp_servers_only(text: str, hide: bool = False) -> str:
    """The MCP server entries of a client's main config, without environment and
    header values. `hide` also removes what may be a key in arguments and URLs.
    Raises ValueError when the file is not the JSON object it should be."""
    config = json.loads(text)
    if not isinstance(config, dict):
        raise ValueError("not a JSON object")
    projects = config.get("projects")
    groups = [("", config)] + [(f" ({path})", p) for path, p in
                               (projects.items() if isinstance(projects, dict) else ()) if isinstance(p, dict)]
    servers = {}
    for suffix, group in groups:
        entries = group.get("mcpServers")
        for name, server in entries.items() if isinstance(entries, dict) else ():
            if isinstance(server, dict):
                server = {k: dict.fromkeys(v, "…") if k in ("env", "headers") and isinstance(v, dict) else v
                          for k, v in server.items()}
            else:
                server = f"not a valid entry ({type(server).__name__})"
            servers[name + suffix] = server
    if not servers:
        return ""
    out = json.dumps({"mcpServers": servers}, indent=1, ensure_ascii=False)
    out = out.encode("utf-8", "replace").decode("utf-8")
    return mask(_URL_LOGIN.sub("…", out)) if hide else out


_LONG_TOKEN = re.compile(r"[A-Za-z0-9_+=-]{24,}")


def mask(snippet: str) -> str:
    """Pattern rules run on config files too; a matched key must not be echoed."""
    return _LONG_TOKEN.sub(lambda m: f"{m[0][:4]}…({len(m[0])} chars)", snippet)


def show(path: str) -> str:
    """A path for output. File names need not be valid Unicode, and a lone
    surrogate would make the whole reply invalid."""
    return path.encode("utf-8", "backslashreplace").decode("utf-8")


def unshow(path: str) -> str:
    """The reverse, for a path that comes back from the reader."""
    return re.sub(r"\\u(dc[89a-f][0-9a-f])", lambda m: chr(int(m[1], 16)), path)


def private_configs() -> set:
    """The files in MCP_ONLY where the clients keep them. A file that merely has
    such a name, in something being checked, is read like any other."""
    return {os.path.realpath(r) for r, _ in standard_roots() if os.path.basename(r) in MCP_ONLY}


def content_id(data: bytes) -> str:
    """What decisions and readings are remembered by. For a private config, of
    the part tomofound looks at; the rest of it changes all the time."""
    return hashlib.sha256(data).hexdigest()


def readable(path: str, roots: list) -> bool:
    """May the assistant read this file? Only inside what was scanned, or the
    clients' own extension directories. Links are resolved first."""
    real = os.path.realpath(os.path.expanduser(path))
    allowed = list(roots)
    # Skills that are links into, say, a dotfiles repo: collect() followed these.
    for root, depth in standard_roots():
        allowed.append(root)
        if depth and os.path.isdir(root):
            allowed += [e.path for e in os.scandir(root) if e.is_symlink()]
    inside = any(real == r or real.startswith(r.rstrip(os.sep) + os.sep)
                 for r in map(os.path.realpath, allowed))
    return inside and _is_safe_root(real)


READ_CHUNK = 40_000  # characters per call, about 10k tokens


def read_file(path: str, roots: list, offset: int = 0) -> dict:
    """One file, a chunk at a time. Credential values are never returned.
    `content_id` says which version of the file the chunk came from."""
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
        if not names & _CREDENTIAL_JSON or any(".env" in n for n in names):
            content = _WITHHELD
        elif os.path.getsize(real) > CREDENTIAL_READ_LIMIT:
            content = "content withheld: too large"
        else:
            with open(real, encoding="utf-8", errors="replace") as f:
                content = _redact_json_text(f.read())
        return {"redacted": True, "content": content, "note": _CREDENTIAL_NOTE}
    if os.path.getsize(real) > FILE_LIMIT:
        return {"error": f"larger than {FILE_LIMIT >> 20} MB"}
    with open(real, "rb") as f:
        data = f.read()
    text = decode(data)
    if real in private_configs():
        try:
            data = mcp_servers_only(text).encode()
            text = mcp_servers_only(text, hide=True) or "no MCP servers"
        except ValueError:
            return {"error": "not valid JSON"}
    offset = max(0, offset)
    result = {"content": text[offset:offset + READ_CHUNK], "content_id": content_id(data)}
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
