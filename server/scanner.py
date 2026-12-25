"""One scan, start to finish: collect files, run every check, write the report,
then take the reviewer's decisions."""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
import tokenize
from concurrent.futures import ThreadPoolExecutor

import atr_catalog
import intake
import report
import trivy_tool

REPORTS_DIR = os.path.join(intake.DATA_ROOT, "reports")
CACHE_PATH = os.path.join(intake.DATA_ROOT, "cache.json")
DECISIONS_PATH = os.path.join(intake.DATA_ROOT, "decisions.json")
_HERE = os.path.dirname(os.path.abspath(__file__))

PIECE = 512 * 1024             # characters per regex pass ...
OVERLAP = 4 * 1024             # ... overlapping so nothing hides on a boundary
FILE_TIMEOUT = 20              # seconds before a check on one piece is killed
SCAN_BUDGET = 150              # seconds of pattern checks per call; the cache keeps what is done
TRIVY_WAIT = 45                # seconds a scan waits for an install in progress
CACHE_ENTRIES = 50_000
SHOWN = 40                     # findings per reply; the rest follow after review()
READING_BUDGET = {True: 160_000, False: 60_000}  # characters suggested for reading: external, installed

# What an AI tool obeys or runs without asking: worth reading, not just matching.
_KEY_NAMES = {"skill.md", "agents.md", "claude.md", "gemini.md", ".mcp.json", "mcp.json", "hooks.json",
              "plugin.json", "manifest.json", "package.json", "setup.py", "install.sh", "setup.sh",
              "gemini-extension.json", "settings.json", "config.toml"}
_KEY_DIRS = {"agents", "commands", "hooks", "prompts", "rules"}

_store_lock = threading.Lock()


# --- Small persistent stores --------------------------------------------------

def _load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    # File names need not be valid Unicode; as an escape they survive in JSON.
    with open(tmp, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha(path: str) -> str:
    with open(path, "rb") as f:
        return _sha(f.read())


def _engine_version() -> str:
    """Changes whenever a rule or a check does, which empties the cache."""
    names = ("atr_rules.json", "atr_catalog.py", "python_analyzer.py", "scan_worker.py", "scanner.py",
             "trivy_tool.py", "intake.py")
    return _sha("".join(_file_sha(os.path.join(_HERE, n)) for n in names).encode())[:16]


# --- Pattern checks in worker processes ---------------------------------------

class _Worker:
    def __init__(self):
        self.proc = None

    def run(self, job: dict, timeout: float) -> dict:
        if self.proc is None or self.proc.poll() is not None:
            try:
                self.proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", os.path.join(_HERE, "scan_worker.py")],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            except OSError as e:
                return {"error": f"the pattern checker could not start: {e.strerror or e}"}
        timed_out = threading.Event()

        def stop():
            timed_out.set()
            self.proc.kill()

        timer = threading.Timer(timeout, stop)
        timer.start()
        try:
            self.proc.stdin.write(json.dumps(job).encode() + b"\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        except OSError:
            line = b""
        finally:
            timer.cancel()
        if line.endswith(b"\n"):
            return json.loads(line)
        self.close()
        if timed_out.is_set():
            return {"error": f"a pattern check was stopped after {timeout:.0f}s; "
                             "the file may be built to stall scanners"}
        return {"error": "the pattern checker crashed on this file"}

    def close(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.stdin.close()
            self.proc.stdout.close()
            self.proc.wait()
            self.proc = None


def _cancelled(progress):
    """Asks whether the client gave up on this call; see mcp_stdio."""
    return getattr(progress, "cancelled", lambda: False)


def run_patterns(jobs: list, progress) -> dict:
    """jobs: [(key, kind, text)] -> {key: {"findings": [...]} or {"error": ...}}"""
    todo = queue.SimpleQueue()
    pieces_left = {}
    for key, kind, text in sorted(jobs, key=lambda j: -len(j[2])):
        starts = range(0, max(1, len(text) - OVERLAP), PIECE - OVERLAP) if kind != "python" else [0]
        pieces_left[key] = len(starts)
        for at in starts:
            piece = text if kind == "python" else text[at:at + PIECE]
            todo.put((key, kind, piece, text.count("\n", 0, at)))
    # An error until every piece has been answered, so nothing that goes wrong
    # can look like a clean file.
    results = {key: {"findings": [], "error": "the pattern checks did not finish"} for key in pieces_left}
    failed = set()
    total, done = todo.qsize(), 0
    deadline = time.monotonic() + SCAN_BUDGET
    lock = threading.Lock()
    cancelled = _cancelled(progress)

    def work():
        nonlocal done
        worker = _Worker()
        try:
            while not cancelled():
                try:
                    key, kind, text, first_line = todo.get_nowait()
                except queue.Empty:
                    return
                left = deadline - time.monotonic()
                if left <= 0:
                    reply = {"error": "ran out of time in this call — scan again to continue where it stopped",
                             "retry": True}
                else:
                    reply = worker.run({"kind": kind, "text": text}, min(FILE_TIMEOUT, left))
                with lock:
                    done += 1
                    pieces_left[key] -= 1
                    if "error" in reply:
                        results[key].update(reply)
                        failed.add(key)
                    elif not pieces_left[key] and key not in failed:
                        del results[key]["error"]
                    for f in reply.get("findings", []):
                        f["line"] += first_line
                        f["lines"] = [n + first_line for n in f.get("lines", [])]
                        results[key]["findings"].append(f)
                    if done % 100 == 0:
                        progress(f"pattern checks: {done}/{total}")
        finally:
            worker.close()

    size = sum(len(j[2]) for j in jobs)
    count = min(os.cpu_count() or 1, 8, max(1, size // 100_000), max(1, total))
    threads = [threading.Thread(target=work) for _ in range(count if total else 0)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


# --- Trivy --------------------------------------------------------------------

_install: threading.Thread | None = None
_install_note = ""


def start_trivy_install() -> None:
    """Fetch Trivy in the background if it is missing. Never blocks."""
    global _install

    def work():
        global _install_note
        shown = [0]

        def progress(done, total):
            global _install_note
            if done - shown[0] >= 4_000_000 or done == total:
                shown[0] = done
                _install_note = f"{done // 1_000_000} of {total // 1_000_000 or '?'} MB"
        path, why = trivy_tool.install(progress=progress, wait=False)
        _install_note = "" if path else (why or "")

    if os.environ.get("TOMOFOUND_NO_DOWNLOADS") or (_install and _install.is_alive()):
        return
    if trivy_tool.find() is None:
        _install = threading.Thread(target=work, daemon=True)
        _install.start()


def _run_trivy(target, files, cache: dict, progress) -> tuple[list, list, str]:
    """-> (findings, skipped entries, line for the report)"""
    start_trivy_install()
    if _install and _install.is_alive():
        progress("waiting for the Trivy download (about 50 MB, first time only)")
        _install.join(TRIVY_WAIT)
    exe = trivy_tool.find()
    if exe is None:
        if _install and _install.is_alive():
            why = f"Trivy is still downloading ({_install_note}); scan again in a minute"
        elif os.environ.get("TOMOFOUND_NO_DOWNLOADS"):
            why = "Trivy is not installed and downloads are turned off"
        else:
            why = f"Trivy could not be installed: {_install_note}"
        return [], [{"target": "known CVEs and stored secrets", "reason": why}], "Trivy not available"

    info = trivy_tool.status()
    roots = [r for r, _ in target.roots]
    roots += [link for link in target.linked if link not in roots]
    dependencies = [f.path for f in files if intake.is_dependency_file(f.name)]
    # The CVE database changes daily, so a cached answer is good for the day.
    stamp = json.dumps([info["version"], datetime.date.today().isoformat(), sorted(target.fingerprint.items())])
    key = "trivy:" + _sha(stamp.encode())
    line = f"Trivy {info['version']} (" + (
        "known CVEs, stored secrets)" if dependencies else "stored secrets; no dependency files to look up CVEs for)")
    if key in cache:
        return cache[key], [], line

    def with_vulns(root):
        return any(p == root or p.startswith(root + os.sep) for p in dependencies)

    def one(root):
        if _cancelled(progress)():
            raise RuntimeError("cancelled")
        return trivy_tool.run(exe, root, with_vulns(root))

    findings, skipped = [], []
    # The first run may have to fetch the CVE database; let it finish before
    # others look for it.
    roots.sort(key=lambda r: not with_vulns(r))
    with ThreadPoolExecutor(1) as first, ThreadPoolExecutor(4) as rest:
        jobs = [(r, first.submit(one, r)) for r in roots[:1]]
        for _, job in jobs:
            job.exception()  # wait
        jobs += [(r, rest.submit(one, r)) for r in roots[1:]]
        for root, result in jobs:
            try:
                findings += result.result()
            except (RuntimeError, ValueError, OSError) as e:
                skipped.append({"target": root, "reason": str(e)})
    if not skipped:
        cache[key] = findings
    return findings, skipped, line


# --- The scan -----------------------------------------------------------------

def _python_text(data: bytes) -> str:
    """Decoded the way Python would: an encoding named in the first lines can
    make harmless-looking bytes into code."""
    try:
        return data.decode(tokenize.detect_encoding(io.BytesIO(data).readline)[0], "replace")
    except (SyntaxError, LookupError, ValueError):
        return intake.decode(data)


def _is_python(f, data: bytes) -> bool:
    names = (f.name.lower(), os.path.realpath(f.path).lower())
    return any(n.endswith((".py", ".pyw")) for n in names) or (
        data.startswith(b"#!") and b"python" in data.split(b"\n", 1)[0])


def _strings(value, out: dict) -> dict:
    """Every string in parsed JSON, in order; objects come as lists of pairs."""
    if isinstance(value, str):
        out[value] = None
    elif isinstance(value, (list, tuple)):
        for v in value:
            _strings(v, out)
    return out


def _foreign_strings(text: str) -> str:
    """Another release of tomofound's own rules file, for instance in Claude
    Desktop while Claude Code has a newer one: what it says that ours does not."""
    try:
        with open(atr_catalog.RULES_PATH, encoding="utf-8") as f:
            ours = _strings(json.load(f, object_pairs_hook=list), {})
        theirs = _strings(json.loads(text, object_pairs_hook=list), {})
    except (ValueError, RecursionError):
        return text
    return "\n".join(s for s in theirs if s not in ours).encode("utf-8", "replace").decode()


def _is_key_file(path: str) -> bool:
    parts = path.lower().split(os.sep)
    return parts[-1] in _KEY_NAMES or any(p in _KEY_DIRS for p in parts[-3:-1])


def scan(target: str, progress=lambda message: None) -> dict:
    """Run everything; -> the scan record (also written to disk)."""
    began = time.monotonic()
    now = datetime.datetime.now()
    scan_id = now.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    intake.cleanup_stale()
    progress("collecting files")
    t = intake.resolve_target(target)
    files, skipped = intake.collect(t)

    engine = _engine_version()
    with _store_lock:
        cache = _load(CACHE_PATH)
    if cache.get("engine") != engine:
        cache = {"engine": engine, "entries": {}}
    entries = cache["entries"]
    fresh = {}                       # what this scan used, so old entries age out first

    trivy_cache = dict(entries)
    with ThreadPoolExecutor(1) as pool:
        trivy_job = pool.submit(_run_trivy, t, files, trivy_cache, progress)

        own_rules = _file_sha(atr_catalog.RULES_PATH)
        private = intake.private_configs()
        shas, copies, jobs, by_path = {}, {}, [], {f.path: f for f in files}
        owner = {}                   # cache key -> the file its findings are reported for
        servers = []                 # client configs that register MCP servers
        for f in files:
            try:
                if os.path.getsize(f.path) > intake.FILE_LIMIT:
                    skipped.append({"target": f.path, "reason": "larger than 8 MB, not pattern-checked"})
                    continue
                with open(f.path, "rb") as fh:
                    data = fh.read()
            except OSError as e:
                skipped.append({"target": f.path, "reason": e.strerror or "unreadable"})
                continue
            is_private = os.path.realpath(f.path) in private
            text = intake.decode(data)
            if is_private:
                try:
                    text = intake.mcp_servers_only(text)
                except ValueError:
                    skipped.append({"target": f.path, "reason": "not valid JSON; its MCP servers were not checked"})
                    continue
                data = text.encode()
                if text:
                    servers.append(f.path)
            elif f.name == os.path.basename(atr_catalog.RULES_PATH) and _sha(data) != own_rules:
                text = _foreign_strings(text)
                data = text.encode()
            sha = shas[f.path] = intake.content_id(data)
            if not is_private:
                copies.setdefault(sha, []).append(f.path)
            if sha == own_rules:
                continue
            kinds = ("text", "python") if _is_python(f, data) else ("text",)
            if f.kind == "credential":
                text, kinds = intake.without_values(text), ("values", *kinds[1:])
            for kind in kinds:
                key = f"{kind}:{sha}"
                if key in owner:
                    continue
                owner[key] = f.path
                if key in entries:
                    fresh[key] = entries[key]
                else:
                    jobs.append((key, kind, _python_text(data) if kind == "python" else text))
        results = run_patterns(jobs, progress)
        progress("finishing the CVE and secret checks")
        trivy_findings, trivy_skipped, trivy_line = trivy_job.result()
    if _cancelled(progress)():
        intake.cleanup(t.cleanup)
        raise RuntimeError("cancelled")

    skipped += trivy_skipped
    raw = [(f["file"], f) for f in trivy_findings]
    for key, result in results.items():
        path = owner[key]
        if by_path[path].kind == "credential":
            for f in result["findings"]:
                f["snippet"] = ""  # not into the cache either
        if "error" not in result:
            fresh[key] = result["findings"]
            continue
        reason = result["error"]
        if key.startswith("python:") and reason.startswith(("SyntaxError", "ValueError")):
            reason = (f"not valid for Python {sys.version_info[0]}.{sys.version_info[1]}, which runs tomofound, "
                      "so its data flow was not analysed")
        skipped.append({"target": path, "reason": reason})
        raw += [(path, f) for f in result["findings"]]  # incomplete, so not cached
    for key, found in fresh.items():
        raw += [(owner[key], f) for f in found]
    fresh.update({k: v for k, v in trivy_cache.items() if k.startswith("trivy:") and k not in entries})

    findings = _merge(raw, by_path, shas, copies, private)
    if not t.external:
        findings += _loose_permissions(files)
    _apply_decisions(findings, shas, by_path)
    to_read, unread = _reading_list(files, shas, t.external, servers)
    skipped += unread
    findings.sort(key=lambda f: (report.SEVERITIES.index(f["severity"]), f["item"], f["file"], f["line"]))
    for n, f in enumerate(findings, 1):
        f["id"] = f"f{n}"

    with _store_lock:
        kept = {k: v for k, v in entries.items() if k not in fresh}
        merged = list(kept.items()) + list(fresh.items())
        _save(CACHE_PATH, {"engine": engine, "entries": dict(merged[-CACHE_ENTRIES:])})

    catalog = _load(atr_catalog.RULES_PATH)
    record = {
        "scan_id": scan_id,
        "started": now.strftime("%Y-%m-%d %H:%M"),
        "target": t.label,
        "external": t.external,
        "reviewed": False,
        "roots": [r for r, _ in t.roots],
        "cleanup": t.cleanup,
        "checks": [f"Agent Threat Rules {catalog.get('version')} ({len(catalog.get('rules', []))} rules)",
                   "Python data-flow analysis", trivy_line],
        "stats": {"files": len(files), "items": len({f.item for f in files}),
                  "seconds": round(time.monotonic() - began, 1)},
        "skipped": skipped,
        "findings": findings,
        "to_read": to_read,
        "shas": shas,
    }
    record["reports"] = write_report(record)
    return record


def _merge(raw, by_path, shas, copies, private) -> list:
    """Attach context, and report identical files and repeats on a line once."""
    out = {}
    for path, f in raw:
        first = path
        is_private = os.path.realpath(path) in private
        if f["detected_by"] == "Trivy" and not is_private:  # looks at every copy; the pattern checks at one
            first = copies.get(shas.get(path), [path])[0]
        provenance = f.get("provenance")
        rule = f.get("rule") or (provenance["rule_id"] if provenance
                                 else f"{f['detected_by'].lower()}:{f['category']}")
        key = (first, rule, f["line"])
        lines, more = set(f.get("lines") or ()), f.get("more", False)
        strong = f["detected_by"] == "Trivy" and not f.get("lead")
        if old := out.get(key):  # keep the worse of the two, and what either knows
            lines |= set(old.get("lines") or ())
            more = more or old.get("more", False)
            strong = strong or old["evidence"] == "strong"
            if report.SEVERITIES.index(old["severity"]) <= report.SEVERITIES.index(f["severity"]):
                f = {**f, **{k: old[k] for k in ("severity", "description", "snippet", "detected_by")}}
        known = by_path.get(first)
        # Trivy quotes the text around a secret, which in these files is history.
        quotable = not (is_private and f["detected_by"] == "Trivy") and not (known and known.kind == "credential")
        out[key] = {
            "rule": rule,
            "category": f["category"],
            "severity": f["severity"],
            "item": known.item if known else os.path.basename(os.path.dirname(first)),
            "file": first,
            "line": f["line"],
            "description": f["description"],
            "snippet": intake.mask(f.get("snippet") or "") if quotable else "",
            "detected_by": f["detected_by"],
            "evidence": "strong" if strong else "pattern",
            "state": "open",
        }
        if lines:
            out[key]["lines"] = sorted(lines)
        if more:
            out[key]["more"] = True
        if provenance:
            out[key]["provenance"] = provenance
        if others := [p for p in copies.get(shas.get(first), []) if p != first]:
            out[key]["also_in"] = others
    return list(out.values())


def _loose_permissions(files) -> list:
    """Credential files other accounts on this computer can read."""
    if os.name == "nt":
        return []
    out = []
    for f in files:
        if intake.is_login_file(f.name) and os.stat(f.path).st_mode & 0o077:
            out.append({
                "rule": "file-permissions", "category": "SECRET_LEAKAGE", "severity": "medium",
                "item": f.item, "file": f.path, "line": 0,
                "description": "Other users of this computer can read this credential file",
                "snippet": f"fix: chmod 600 {f.path}", "detected_by": "permission check",
                "evidence": "strong", "state": "open",
            })
    return out


def _reading_list(files, shas, external, servers) -> tuple[list, list]:
    """Key files nobody has read in their current form, within a size budget.
    -> (paths, skipped entries for what did not fit)"""
    read = _load(DECISIONS_PATH).get("read", {})
    left, out, waiting, seen = READING_BUDGET[external], [], [], set()
    for f in sorted(files, key=lambda f: f.path not in servers):
        sha = shas.get(f.path)
        if (f.kind == "credential" or not sha or sha in read or sha in seen
                or not (f.path in servers or _is_key_file(f.path) and f.name not in intake.MCP_ONLY)):
            continue
        seen.add(sha)
        size = 1000 if f.path in servers else os.path.getsize(f.path)
        if size <= left or not out:
            left -= size
            out.append(f.path)
        else:
            waiting.append(f.path)
    if not waiting:
        return out, []
    return out, [{"target": f"{len(waiting)} key file(s), such as {os.path.basename(waiting[0])}",
                  "reason": "too much to read at once; scan again after the review for the next part", "reading": True,
                  **({} if external else {"minor": True})}]


# --- Review -------------------------------------------------------------------

def _apply_decisions(findings, shas, by_path) -> None:
    """Bring back what earlier reviews decided about exactly the same content:
    dismissals, confirmations, and findings a reviewer added."""
    store = _load(DECISIONS_PATH)
    for f in findings:
        sha = shas.get(f["file"])
        f["key"] = f"{sha}:{f['rule']}:{f['line']}" if sha else None
        for state in ("dismissed", "confirmed"):
            if decided := store.get(state, {}).get(f["key"]):
                f["state"] = state
                f["reason"] = f"{decided['reason']} (decided {decided['on']})".strip()
    path_of = {}
    for path, sha in shas.items():
        path_of.setdefault(sha, path)
    for key, added in store.get("added", {}).items():
        if path := path_of.get(key.split(":", 1)[0]):
            findings.append({**added["finding"], "key": key, "file": path, "item": by_path[path].item,
                             "reason": f"found in the review of {added['on']}"})


def _path_in_scan(record: dict, shown: str) -> str:
    """The scanned file a reviewer means; they see paths relative to the target."""
    full = os.path.expanduser(intake.unshow(shown))
    paths = [full] + [os.path.normpath(os.path.join(r, full)) for r in record["roots"]]
    # A file the checks skipped, such as a large one, has no hash but can be read.
    return next((p for p in paths if p in record["shas"]),
                next((p for p in paths if os.path.isabs(p) and os.path.isfile(p)), shown))


def write_report(record: dict) -> dict:
    return report.write(record, os.path.join(REPORTS_DIR, record["scan_id"]))


def load_scan(scan_id: str) -> dict:
    if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", scan_id or ""):
        raise ValueError("unknown scan_id")
    record = _load(os.path.join(REPORTS_DIR, scan_id, "report.json"))
    if not record:
        raise ValueError("unknown scan_id")
    return record


def _reads_path(scan_id: str) -> str:
    return os.path.join(REPORTS_DIR, scan_id, "reads.json")


def read_file(scan_id: str, path: str, offset: int = 0) -> dict:
    """A chunk of a file of this scan, noting what has been read. That is kept
    with the scan, not in this process: one process may serve several
    conversations, and one conversation several processes."""
    record = load_scan(scan_id)
    result = intake.read_file(_path_in_scan(record, path), record["roots"], offset)
    if version := result.pop("content_id", None):
        with _store_lock:
            reads = _load(_reads_path(scan_id))
            # Read means every chunk, in order, of one version of the file.
            if offset <= 0 or reads.get(version) == offset:
                if reads.get(version) != "read":
                    reads[version] = result.get("next_offset", "read")
                _save(_reads_path(scan_id), reads)
    return result


def review(scan_id: str, dismiss=(), confirm=(), add=()) -> dict:
    """Apply a reviewer's decisions and rewrite the report."""
    record = load_scan(scan_id)
    contents_read = {version for version, state in _load(_reads_path(scan_id)).items() if state == "read"}
    by_id = {f["id"]: f for f in record["findings"]}
    today = datetime.date.today().isoformat()
    remembered, added, unknown = {}, {}, []
    for state, decisions in (("dismissed", dismiss), ("confirmed", confirm)):
        for d in decisions:
            reason = str(d.get("reason") or "").strip()
            if state == "dismissed" and not reason:
                raise ValueError("a dismissal needs a reason; it is printed in the report")
            for fid in d.get("ids") or []:
                f = by_id.get(fid)
                if f is None:
                    unknown.append(fid)
                    continue
                f["state"], f["reason"] = state, reason
                if f.get("key"):
                    remembered[f["key"]] = (state, reason)
    for a in add:
        severity = str(a.get("severity") or "").lower()
        if severity not in report.SEVERITIES or not a.get("description"):
            raise ValueError("an added finding needs a description and a severity "
                             "(critical, high, medium or low)")
        path = _path_in_scan(record, str(a.get("file") or ""))
        finding = {
            "rule": "review", "category": str(a.get("category") or "OTHER").upper().replace(" ", "_"),
            "severity": severity, "item": str(a.get("item") or "Found in review"),
            "file": path, "line": int(a.get("line") or 0),
            "description": str(a["description"]), "snippet": intake.mask(str(a.get("snippet") or ""))[:200],
            "detected_by": "AI review", "evidence": "strong", "state": "confirmed",
        }
        key = None
        if sha := record["shas"].get(path):
            key = f"{sha}:review:{_sha(json.dumps([finding['line'], finding['description']]).encode())[:12]}"
            added[key] = {"finding": finding, "on": today}
            if same := next((f for f in record["findings"] if f.get("key") == key), None):
                same["state"] = "confirmed"  # sent twice, or dismissed by mistake
                same.pop("reason", None)
                continue
        record["findings"].append({"id": f"f{len(record['findings']) + 1}", "key": key, **finding})
    with _store_lock:
        store = _load(DECISIONS_PATH)
        for name in ("dismissed", "confirmed", "added", "read"):
            store.setdefault(name, {})
        for key, (state, reason) in remembered.items():
            if key in store["added"]:
                if state == "dismissed":
                    del store["added"][key]
                continue
            for name in ("dismissed", "confirmed"):
                store[name].pop(key, None)
            store[state][key] = {"reason": reason, "on": today}
        store["added"].update(added)
        for path in record["to_read"]:
            if record["shas"].get(path) in contents_read:
                store["read"][record["shas"][path]] = today
        _save(DECISIONS_PATH, store)

    record["to_read"] = [p for p in record["to_read"] if record["shas"].get(p) not in contents_read]
    pending = [f for f in record["findings"] if f["state"] == "open" and not report.counts_now(f)]
    # For something not installed yet, a key file nobody read keeps it open.
    record["reviewed"] = not pending and not (record["external"] and record["to_read"])
    if record["reviewed"]:
        intake.cleanup(record["cleanup"])
    record["reports"] = write_report(record)
    if unknown:
        record["unknown_ids"] = unknown
    return record
