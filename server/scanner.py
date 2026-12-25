"""One scan, start to finish: collect files, run every check, write the report,
then take the reviewer's decisions."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import atr_catalog
import intake
import report
import trivy_tool

REPORTS_DIR = os.path.join(intake.DATA_ROOT, "reports")
CACHE_PATH = os.path.join(intake.DATA_ROOT, "cache.json")
DECISIONS_PATH = os.path.join(intake.DATA_ROOT, "decisions.json")
_HERE = os.path.dirname(os.path.abspath(__file__))

FILE_LIMIT = 8 * 1024 * 1024   # larger files are reported, not read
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
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha(path: str) -> str:
    with open(path, "rb") as f:
        return _sha(f.read())


def _engine_version() -> str:
    """Changes whenever a rule or a check does, which empties the cache."""
    names = ("atr_rules.json", "atr_catalog.py", "python_analyzer.py", "scan_worker.py", "scanner.py")
    return _sha("".join(_file_sha(os.path.join(_HERE, n)) for n in names).encode())[:16]


# --- Pattern checks in worker processes ---------------------------------------

class _Worker:
    def __init__(self):
        self.proc = None

    def run(self, job: dict, timeout: float) -> dict:
        if self.proc is None or self.proc.poll() is not None:
            self.proc = subprocess.Popen(
                [sys.executable, "-I", "-S", os.path.join(_HERE, "scan_worker.py")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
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
    results = {key: {"findings": []} for key in pieces_left}
    total, done = todo.qsize(), 0
    deadline = time.monotonic() + SCAN_BUDGET
    lock = threading.Lock()

    def work():
        nonlocal done
        worker = _Worker()
        try:
            while True:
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
                    if "error" in reply:
                        results[key].update(reply)
                    for f in reply.get("findings", []):
                        f["line"] += first_line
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
    dependency_dirs = [f.path for f in files if f.kind in ("lock", "manifest")]
    # The CVE database changes daily, so a cached answer is good for the day.
    stamp = json.dumps([info["version"], datetime.date.today().isoformat(), sorted(target.fingerprint.items())])
    key = "trivy:" + _sha(stamp.encode())
    if key in cache:
        return cache[key], [], f"Trivy {info['version']} (known CVEs, stored secrets)"

    def one(root):
        return trivy_tool.run(exe, root, any(p.startswith(root) for p in dependency_dirs))

    findings, skipped = [], []
    # The first run may have to fetch the CVE database; let it finish before
    # others look for it.
    roots.sort(key=lambda r: not any(p.startswith(r) for p in dependency_dirs))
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
    return findings, skipped, f"Trivy {info['version']} (known CVEs, stored secrets)"


# --- The scan -----------------------------------------------------------------

_LONG_TOKEN = re.compile(r"[A-Za-z0-9_+=-]{24,}")


def _mask(snippet: str) -> str:
    """Pattern rules run on config files too; a matched key must not be echoed."""
    return _LONG_TOKEN.sub(lambda m: f"{m[0][:4]}…({len(m[0])} chars)", snippet)


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8", "replace")


def _mcp_servers_only(text: str) -> str:
    """The MCP server entries of a client's main config, without env values."""
    try:
        config = json.loads(text)
        servers = dict(config.get("mcpServers") or {})
        for path, project in (config.get("projects") or {}).items():
            for name, server in (project.get("mcpServers") or {}).items():
                servers[f"{name} ({path})"] = server
        for server in servers.values():
            if isinstance(server.get("env"), dict):
                server["env"] = dict.fromkeys(server["env"], "…")
    except (ValueError, AttributeError, TypeError):
        return ""
    return json.dumps({"mcpServers": servers}, indent=1, ensure_ascii=False)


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
        shas, copies, jobs, by_path = {}, {}, [], {f.path: f for f in files}
        for f in files:
            try:
                if os.path.getsize(f.path) > FILE_LIMIT:
                    skipped.append({"target": f.path, "reason": "larger than 8 MB, not pattern-checked"})
                    continue
                with open(f.path, "rb") as fh:
                    data = fh.read()
            except OSError as e:
                skipped.append({"target": f.path, "reason": e.strerror or "unreadable"})
                continue
            sha = shas[f.path] = _sha(data)
            copies.setdefault(sha, []).append(f.path)
            if len(copies[sha]) > 1 or f.kind in ("credential", "lock") or sha == own_rules:
                continue
            text = _decode(data)
            if f.name in intake.MCP_ONLY:
                text = _mcp_servers_only(text)
            for kind in ("text", "python") if f.name.lower().endswith(".py") else ("text",):
                key = f"{kind}:{sha}"
                if key in entries:
                    fresh[key] = entries[key]
                else:
                    jobs.append((key, kind, text))
        results = run_patterns(jobs, progress)
        progress("finishing the CVE and secret checks")
        trivy_findings, trivy_skipped, trivy_line = trivy_job.result()

    skipped += trivy_skipped
    raw = [(f["file"], f) for f in trivy_findings]
    for key, result in results.items():
        path = copies[key.split(":", 1)[1]][0]
        if "error" not in result:
            fresh[key] = result["findings"]
        elif not (key.startswith("python:") and result["error"].startswith("SyntaxError")):
            skipped.append({"target": path, "reason": result["error"]})
            raw += [(path, f) for f in result["findings"]]  # incomplete, so not cached
    for key, found in fresh.items():
        path = copies[key.split(":", 1)[1]][0]
        raw += [(path, f) for f in found]
    fresh.update({k: v for k, v in trivy_cache.items() if k.startswith("trivy:") and k not in entries})

    findings = _merge(raw, by_path, shas, copies)
    if not t.external:
        findings += _loose_permissions(files)
    _apply_decisions(findings, shas)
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
        "to_read": _reading_list(files, shas, t.external),
        "shas": {p: s for p, s in shas.items() if _is_key_file(p)},
    }
    record["reports"] = write_report(record)
    return record


def _merge(raw, by_path, shas, copies) -> list:
    """Attach context, and report identical files once."""
    out = {}
    for path, f in raw:
        first = copies.get(shas.get(path), [path])[0]
        provenance = f.get("provenance")
        rule = f.get("rule") or (provenance["rule_id"] if provenance else f"ast:{f['category']}")
        key = (first, rule, f["line"])
        if key in out:
            continue
        known = by_path.get(first)
        out[key] = {
            "rule": rule,
            "category": f["category"],
            "severity": f["severity"],
            "item": known.item if known else os.path.basename(os.path.dirname(first)),
            "file": first,
            "line": f["line"],
            "description": f["description"],
            "snippet": _mask(f.get("snippet") or ""),
            "detected_by": f["detected_by"],
            "evidence": "strong" if f["detected_by"] == "Trivy" else "pattern",
            "state": "open",
        }
        if provenance:
            out[key]["provenance"] = provenance
        if others := copies.get(shas.get(first), [])[1:]:
            out[key]["also_in"] = others
    return list(out.values())


def _loose_permissions(files) -> list:
    """Credential files other accounts on this computer can read."""
    if os.name == "nt":
        return []
    out = []
    for f in files:
        if f.kind == "credential" and os.stat(f.path).st_mode & 0o077:
            out.append({
                "rule": "file-permissions", "category": "SECRET_LEAKAGE", "severity": "medium",
                "item": f.item, "file": f.path, "line": 0,
                "description": "Other users of this computer can read this credential file",
                "snippet": f"fix: chmod 600 {f.path}", "detected_by": "permission check",
                "evidence": "strong", "state": "open",
            })
    return out


def _reading_list(files, shas, external) -> list:
    """Key files nobody has read in their current form, within a size budget."""
    read = _load(DECISIONS_PATH).get("read", {})
    left, out, seen = READING_BUDGET[external], [], set()
    for f in files:
        sha = shas.get(f.path)
        if (f.kind == "credential" or f.name in intake.MCP_ONLY or not _is_key_file(f.path)
                or not sha or sha in read or sha in seen):
            continue
        seen.add(sha)
        size = os.path.getsize(f.path)
        if size <= left:
            left -= size
            out.append(f.path)
    return out


# --- Review -------------------------------------------------------------------

def _decision_key(f: dict, shas: dict) -> str | None:
    sha = shas.get(f["file"])
    return f"{sha}:{f['rule']}" if sha else None


def _apply_decisions(findings, shas) -> None:
    """Re-use earlier dismissals, for exactly the same file content and rule."""
    dismissed = _load(DECISIONS_PATH).get("dismissed", {})
    for f in findings:
        key = _decision_key(f, shas)
        f["key"] = key
        if key in dismissed:
            f["state"] = "dismissed"
            f["reason"] = f"{dismissed[key]['reason']} (decided {dismissed[key]['on']})"


def write_report(record: dict) -> dict:
    return report.write(record, os.path.join(REPORTS_DIR, record["scan_id"]))


def load_scan(scan_id: str) -> dict:
    if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", scan_id or ""):
        raise ValueError("unknown scan_id")
    record = _load(os.path.join(REPORTS_DIR, scan_id, "report.json"))
    if not record:
        raise ValueError("unknown scan_id")
    return record


def review(scan_id: str, dismiss=(), confirm=(), add=(), files_read=()) -> dict:
    """Apply a reviewer's decisions and rewrite the report."""
    record = load_scan(scan_id)
    by_id = {f["id"]: f for f in record["findings"]}
    today = datetime.date.today().isoformat()
    remembered, unknown = {}, []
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
        record["findings"].append({
            "id": f"f{len(record['findings']) + 1}", "rule": "review", "key": None,
            "category": str(a.get("category") or "OTHER").upper().replace(" ", "_"),
            "severity": severity, "item": str(a.get("item") or "Found in review"),
            "file": str(a.get("file") or ""), "line": int(a.get("line") or 0),
            "description": str(a["description"]), "snippet": _mask(str(a.get("snippet") or ""))[:200],
            "detected_by": "AI review", "evidence": "strong", "state": "confirmed",
        })
    with _store_lock:
        store = _load(DECISIONS_PATH)
        old = store.setdefault("dismissed", {})
        for key, (state, reason) in remembered.items():
            old.pop(key, None)
            if state == "dismissed":
                old[key] = {"reason": reason, "on": today}
        for path in files_read:
            if sha := record["shas"].get(path):
                store.setdefault("read", {})[sha] = today
        _save(DECISIONS_PATH, store)

    record["to_read"] = [p for p in record["to_read"] if p not in set(files_read)]
    pending = [f for f in record["findings"] if f["state"] == "open" and not report.counts_now(f)]
    if not pending:
        record["reviewed"] = True
        if record["external"] and record["to_read"]:
            note = {"target": f"{len(record['to_read'])} key file(s)", "minor": True,
                    "reason": "suggested for reading, not read in this review"}
            record["skipped"] = [s for s in record["skipped"] if s["reason"] != note["reason"]] + [note]
        intake.cleanup(record["cleanup"])
    record["reports"] = write_report(record)
    if unknown:
        record["unknown_ids"] = unknown
    return record
