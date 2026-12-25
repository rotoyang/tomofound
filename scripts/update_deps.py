#!/usr/bin/env python3
"""Move the pinned Trivy and Agent Threat Rules releases to the newest usable one.

    pip install 'PyYAML>=6,<7'
    python scripts/update_deps.py                          # whatever is old enough
    python scripts/update_deps.py --trivy 0.77.0           # exactly this, at any age
    python scripts/update_deps.py --smoke                  # does the pinned Trivy work?

.github/workflows/update-deps.yml runs this every week and opens a pull request.
Maintainers and CI only; users never run it. Needs Python 3.11 and git.

It changes files and never commits. A release is taken only when

* nothing in it changed for MIN_AGE_DAYS. Trivy shipped a malicious release with
  matching checksums in March 2026; the wait lets others find the next one;
* its LICENSE is, byte for byte, the text a person reviewed;
* for the rules: build_atr_rules.py accepts it, and every new pattern has been
  counted on harmless files, so that a noisy one is seen before it ships.

Otherwise that dependency stays as it was and the report says why. The other one
is still updated.
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
import atr_catalog  # noqa: E402
import trivy_tool  # noqa: E402

MIN_AGE_DAYS = 7
TRIVY, ATR = "aquasecurity/trivy", "Agent-Threat-Rule/agent-threat-rules"
# Apache-2.0, as reviewed at v0.76.2. For the rules, build_atr_rules.py has its own.
TRIVY_LICENSE_SHA256 = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
TRIVY_ARCHIVES = ("Linux-64bit.tar.gz", "Linux-ARM64.tar.gz", "macOS-64bit.tar.gz",
                  "macOS-ARM64.tar.gz", "windows-64bit.zip")  # trivy_tool._asset_name
# Instruction and config files by first-party and well-known vendors. Only read,
# to count matches; the report quotes a few words of a match. Both repositories
# have an Apache-2.0 LICENSE at the root. Do not add one without a LICENSE file.
HARMLESS = ("anthropics/claude-plugins-official", "cloudflare/skills")
HARMLESS_FILES = {".md", ".json", ".yaml", ".yml", ".toml"}
NOISY_SHARE = 0.01  # the share of files at which NOISY_PATTERNS were looked into
LISTED = 60  # entries per list in the report; GitHub limits its length


class Blocked(Exception):
    """This release cannot be taken without a person."""


# --- Which release ------------------------------------------------------------

def version_key(tag: str):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag)
    return tuple(map(int, m.groups())) if m else None


def last_change(release: dict) -> dt.datetime:
    """When the release or any file in it last changed: replacing a file in an
    old release must not make it look like one that has stood the test of time."""
    times = [release["published_at"], *(a["updated_at"] for a in release.get("assets", []))]
    return max(dt.datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)


def choose(releases: list, current: str, now: dt.datetime):
    """-> (newest release to take or None, newer tags that are still too young)"""
    usable, young = [], []
    for r in releases:
        key = version_key(r["tag_name"])
        if r["draft"] or r["prerelease"] or key is None or key <= version_key(current):
            continue
        old_enough = now - last_change(r) >= dt.timedelta(days=MIN_AGE_DAYS)
        (usable if old_enough else young).append((key, r))
    best = max(usable, key=lambda x: x[0], default=None)
    waiting = [r["tag_name"] for key, r in sorted(young, key=lambda x: x[0]) if not best or key > best[0]]
    return best and best[1], waiting


def fetch(url: str, headers=None, limit: int = 20 * 1024 * 1024) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=60) as r:
        return r.read(limit)


def releases(repo: str) -> list:
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    return json.loads(fetch(f"https://api.github.com/repos/{repo}/releases?per_page=50", headers))


# --- Editing files ------------------------------------------------------------

def edit(name: str, *changes) -> None:
    """Apply (regex, replacement) pairs, each of which must match exactly once."""
    path = ROOT / name
    path.write_text(substitute(path.read_text(encoding="utf-8"), name, changes), encoding="utf-8")


def substitute(text: str, name: str, changes) -> str:
    for pattern, new in changes:
        text, n = re.subn(pattern, lambda m: new, text, flags=re.MULTILINE)  # noqa: B023
        if n != 1:
            raise Blocked(f"{name}: expected one match for {pattern!r}, found {n}")
    return text


def readme_counts(catalog: dict) -> list:
    """The numbers README.md gives about the rules."""
    dropped = dict(catalog["dropped"])
    runtime = dropped.pop("no pattern usable on a file", 0)
    sample = dropped.pop("cannot match its own upstream sample", 0)
    ordinary = dropped.pop("matches ordinary documentation", 0)
    retired = (dropped.pop("deprecated upstream", 0)
               + dropped.pop("condition: all with a runtime-only condition", 0))
    if dropped:
        raise Blocked(f"rules were dropped for a reason README.md does not explain: {dropped}")
    used, total = len(catalog["rules"]), catalog["upstream_rules"]
    patterns = sum(len(r["patterns"]) for r in catalog["rules"])
    return [
        (r"\d+ of its \d+ rules", f"{used} of its {total} rules"),
        (r"Each of the [\d,]+ patterns", f"Each of the {patterns:,} patterns"),
        (r"Of the \d+ upstream rules, \d+ are not used", f"Of the {total} upstream rules, {total - used} are not used"),
        (r"^\| \d+ \| look at things", f"| {runtime} | look at things"),
        (r"^\| \d+ \| do not match upstream", f"| {sample} | do not match upstream"),
        (r"^\| \d+ \| retired upstream", f"| {retired} | retired upstream"),
        (r"^\| \d+ \| consist of one pattern", f"| {ordinary} | consist of one pattern"),
    ]


def changelog(text: str, name: str, old: str, new: str) -> str:
    """Note the upgrade under Unreleased, as one line per dependency however
    many upgrades there are between two releases of tomofound."""
    head, title, section = "# Changelog\n", "\n## [Unreleased]\n", "\n### Dependencies\n"
    if title not in text:
        text = text.replace(head, head + title, 1)
    start = text.index(title) + len(title)
    end = text.find("\n## [", start)
    end = len(text) if end < 0 else end
    part = text[start:end]
    if m := re.search(rf"^- {re.escape(name)} (\S+) → \S+\.\n", part, re.MULTILINE):
        part = part.replace(m[0], f"- {name} {m[1]} → {new}.\n")
    else:
        if section not in part:
            part = part.rstrip("\n") + "\n" + section if part.strip() else section
        part = part.replace(section, section + f"- {name} {old} → {new}.\n", 1)
    return text[:start] + part + text[end:]


# --- Trivy --------------------------------------------------------------------

def update_trivy(old: str, new: str) -> list:
    licence = fetch(f"https://raw.githubusercontent.com/{TRIVY}/v{new}/LICENSE")
    if hashlib.sha256(licence).hexdigest() != TRIVY_LICENSE_SHA256:
        raise Blocked("its LICENSE is not the reviewed Apache-2.0 text. Read it, then update "
                      "TRIVY_LICENSE_SHA256 in scripts/update_deps.py")
    listed = trivy_tool._fetch_trivy_checksums(new)
    if missing := [a for a in TRIVY_ARCHIVES if f"trivy_{new}_{a}" not in listed]:
        raise Blocked(f"it has no build for {', '.join(missing)}")
    edit("server/trivy_tool.py", (rf'^_TRIVY_PIN = "{re.escape(old)}"$', f'_TRIVY_PIN = "{new}"'))
    readme = ROOT / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    return ["- LICENSE: the reviewed Apache-2.0 text, unchanged.",
            f"- Published checksums cover all {len(TRIVY_ARCHIVES)} builds tomofound installs."]


SMOKE_FILES = {
    # Built up here so that this file does not itself look like a leaked key.
    "deploy.py": 'TOKEN = "ghp_' + "".join(chr(97 + i * 7 % 26) + str(i % 10) for i in range(18)) + '"\n',
    "requirements.txt": "PyYAML==5.3\n",
}


def smoke() -> None:
    """Download the pinned Trivy as a user would and let it find two planted problems."""
    path, why = trivy_tool.install()
    if not path or path != trivy_tool.TOOLS_TRIVY:
        raise SystemExit(f"Trivy was not installed: {why or f'{path} on PATH is used instead'}")
    with tempfile.TemporaryDirectory() as d:
        for name, text in SMOKE_FILES.items():
            (pathlib.Path(d) / name).write_text(text, encoding="utf-8")
        found = {pathlib.Path(f["file"]).name for f in trivy_tool.run(path, d, True)}
    if missing := set(SMOKE_FILES) - found:
        raise SystemExit(f"Trivy {trivy_tool._TRIVY_PIN} runs, but found nothing in {sorted(missing)}")
    print(f"Trivy {trivy_tool._TRIVY_PIN}: installed, verified, and found the planted secret and CVE")


# --- Agent Threat Rules -------------------------------------------------------

def code(text: str) -> str:
    """Upstream text for a Markdown table: no formatting, links or mentions."""
    return "`" + " ".join(text.replace("`", "'").replace("|", "\\|").split())[:160] + "`"


def listing(title: str, lines: list) -> list:
    more = [f"- … and {len(lines) - LISTED} more"] if len(lines) > LISTED else []
    return ["", f"**{title}: {len(lines)}**", "", *lines[:LISTED], *more] if lines else []


def new_patterns(before: dict, after: dict) -> dict:
    """`after`, holding only the patterns `before` lacks, each as a rule of its own."""
    known = {p["re"] for r in before["rules"] for p in r["patterns"]}
    return {**after, "rules": [{**r, "mode": "any", "patterns": [p]} for r in after["rules"]
                               for p in r["patterns"] if p["re"] not in known]}


def harmless_texts(folder: str) -> list:
    texts = set()
    for repo in HARMLESS:
        target = os.path.join(folder, repo.replace("/", "-"))
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{repo}", target], check=True)
        for path in pathlib.Path(target).rglob("*"):
            if path.suffix.lower() in HARMLESS_FILES and path.is_file() and not path.is_symlink():
                texts.add(path.read_text(encoding="utf-8", errors="replace"))
    return sorted(texts)


def count_hits(catalog: dict, texts: list) -> list:
    """-> [(number of texts, rule, example)] for every pattern that matches, most first"""
    # One catalog per pattern would be slow; a unique id per pattern does the same.
    numbered = {**catalog, "rules": [{**r, "id": n} for n, r in enumerate(catalog["rules"])]}
    matcher, hits = atr_catalog.Catalog(json.loads(json.dumps(numbered))), {}
    for text in texts:
        for f in matcher.match(text):
            hits.setdefault(f["provenance"]["rule_id"], []).append(f["snippet"])
    return sorted(((len(s), catalog["rules"][n], s[0]) for n, s in hits.items()), key=lambda x: -x[0])


def rules_report(before: dict, after: dict, texts: list) -> list:
    old, new = ({r["id"]: r for r in c["rules"]} for c in (before, after))

    def line(r):
        return f"- {r['id']} ({r['severity']}) {code(r['title'])}"

    def essence(r):
        return r["severity"], r["mode"], [p["re"] for p in r["patterns"]]
    changed = [i for i in new if i in old and essence(new[i]) != essence(old[i])]
    fresh = new_patterns(before, after)
    hits = count_hits(fresh, texts)
    noisy = [h for h in hits if h[0] >= NOISY_SHARE * len(texts)]
    out = ["- LICENSE: the reviewed MIT text, unchanged.",
           f"- {len(new)} of {after['upstream_rules']} rules used (before: {len(old)} of {before['upstream_rules']}).",
           "- The fast matcher agrees with running every regex on all upstream samples.",
           f"- {len(fresh['rules'])} new patterns, tried on {len(texts)} harmless files: {len(hits)} match any, "
           f"**{len(noisy)} match {NOISY_SHARE:.0%} or more**."]
    if hits:
        out += ["", "| Harmless files hit | Rule | Pattern | Example |", "|---|---|---|---|"]
        for n, r, example in hits[:LISTED]:
            pattern = r["patterns"][0]["re"]
            mark = "⚠️ " if n >= NOISY_SHARE * len(texts) else ""
            out.append(f"| {mark}{n} | {r['id']} | `{hashlib.sha256(pattern.encode()).hexdigest()[:12]}` | {code(example)} |")
        out += ["", "⚠️ marks a pattern to look at: if the example is ordinary text, add the hash to "
                "`NOISY_PATTERNS` in `scripts/build_atr_rules.py`, run that script, and push to this branch."] if noisy else []
    out += listing("Rules added", [line(new[i]) for i in new if i not in old])
    out += listing("Rules no longer used", [line(old[i]) for i in old if i not in new])
    out += listing("Rules changed", [line(new[i]) for i in changed])
    return out


def update_atr(old: str, new: str) -> list:
    rules = ROOT / "server" / "atr_rules.json"
    before = json.loads(rules.read_text(encoding="utf-8"))
    edit("scripts/build_atr_rules.py", (rf'^ATR_PIN = "{re.escape(old)}"$', f'ATR_PIN = "{new}"'))
    built = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_atr_rules.py")],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if built.returncode:
        raise Blocked(f"the build refuses it: {(built.stderr.strip().splitlines() or ['no message'])[-1]}")
    after = json.loads(rules.read_text(encoding="utf-8"))
    readme = ROOT / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    edit("README.md", *readme_counts(after))
    with tempfile.TemporaryDirectory() as folder:
        return rules_report(before, after, harmless_texts(folder))


# --- Putting it together ------------------------------------------------------

TOUCHED = ("README.md", "CHANGELOG.md", "server/trivy_tool.py", "server/atr_rules.json",
           "server/atr_rules.LICENSE", "scripts/build_atr_rules.py")


def upgrade(name: str, repo: str, old: str, wanted, update, now: dt.datetime):
    """-> (new version or None, report lines, whether a person is needed)"""
    before = {f: (ROOT / f).read_bytes() for f in TOUCHED}
    new = wanted
    try:
        about = "- Chosen by hand, so its age was not checked."
        if not wanted:
            release, waiting = choose(releases(repo), old, now)
            later = f"{', '.join(waiting)} changed less than {MIN_AGE_DAYS} days ago and will be looked at later."
            if release is None:
                return None, [f"### {name}: stays at {old}", "", f"- {later if waiting else 'This is the newest release.'}"], False
            new = release["tag_name"] if old.startswith("v") else release["tag_name"].lstrip("v")
            about = f"- Unchanged upstream since {last_change(release):%Y-%m-%d}." + (f" {later}" if waiting else "")
        elif version_key(new) is None or new.startswith("v") != old.startswith("v"):
            raise Blocked(f"write the version like {old}")
        checks = update(old, new)
        log = ROOT / "CHANGELOG.md"
        log.write_text(changelog(log.read_text(encoding="utf-8"), name, old, new), encoding="utf-8")
    except Exception as e:  # noqa: BLE001 — one dependency must not hold up the other
        for f, content in before.items():
            (ROOT / f).write_bytes(content)
        why = str(e) if isinstance(e, Blocked) else f"{type(e).__name__}: {e}"
        return None, [f"### {name}: not updated", "", f"- Stays at {old}, {new or 'newer releases'} not taken: {why}"], True
    tags = [v if v.startswith("v") else f"v{v}" for v in (old, new)]
    links = (f"- [Release notes](https://github.com/{repo}/releases/tag/{tags[1]}), "
             f"[all changes](https://github.com/{repo}/compare/{tags[0]}...{tags[1]})")
    return new, [f"### {name}: {old} → {new}", "", links, about, *checks], False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--trivy", metavar="0.77.0", help="take exactly this release")
    ap.add_argument("--atr", metavar="v4.4.0", help="take exactly this release")
    ap.add_argument("--report", help="write the pull request text here")
    ap.add_argument("--smoke", action="store_true", help="only try out the pinned Trivy")
    args = ap.parse_args()
    if args.smoke:
        smoke()
        return 0
    now = dt.datetime.now(dt.timezone.utc)
    atr_pin = json.loads((ROOT / "server" / "atr_rules.json").read_text(encoding="utf-8"))["version"]
    by_hand = args.trivy or args.atr
    done, report, stuck = [], [], False
    for name, short, repo, old, wanted, update in (
            ("Trivy", "trivy", TRIVY, trivy_tool._TRIVY_PIN, args.trivy, update_trivy),
            ("Agent Threat Rules", "atr", ATR, atr_pin, args.atr, update_atr)):
        if by_hand and not wanted:
            continue
        new, lines, needs_person = upgrade(name, repo, old, wanted, update, now)
        report += [*lines, ""]
        stuck |= needs_person
        if new:
            done.append((name, short, new))
    text = "\n".join(report)
    print(text)
    if args.report:
        pathlib.Path(args.report).write_text(text, encoding="utf-8")
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"branch={'deps/' + '-'.join(f'{s}-{v}' for _, s, v in done) if done else ''}\n")
            f.write(f"title=Update {' and '.join(f'{n} to {v}' for n, _, v in done)}\n")
            f.write(f"stuck={str(stuck).lower()}\n")
    return int(stuck and not done)


if __name__ == "__main__":
    raise SystemExit(main())
