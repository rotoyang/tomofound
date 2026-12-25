"""The weekly dependency update: which release it takes, and what it writes."""

import datetime as dt
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import update_deps  # noqa: E402

NOW = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)
CATALOG = json.loads((ROOT / "server" / "atr_rules.json").read_text(encoding="utf-8"))


def release(tag, days_old, asset_days_old=None, **extra):
    def at(days):
        return (NOW - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assets = [] if asset_days_old is None else [{"updated_at": at(asset_days_old)}]
    return {"tag_name": tag, "draft": False, "prerelease": False, "published_at": at(days_old),
            "assets": assets, **extra}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A copy of the files the updater writes."""
    for name in update_deps.TOUCHED:
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    monkeypatch.setattr(update_deps, "ROOT", tmp_path)
    return tmp_path


def content(repo):
    return {name: (repo / name).read_bytes() for name in update_deps.TOUCHED}


# --- Which release ------------------------------------------------------------

def test_takes_the_newest_release_that_is_old_enough():
    found = [release("v1.10.0", 8), release("v1.9.0", 30), release("v1.10.1", 6)]
    best, waiting = update_deps.choose(found, "1.8.0", NOW)
    assert best["tag_name"] == "v1.10.0" and waiting == ["v1.10.1"]


def test_never_goes_back_or_takes_previews():
    found = [release("v1.0.0", 90), release("v0.9.0", 9), release("v2.0.0", 9, prerelease=True),
             release("v2.1.0", 9, draft=True), release("v3.0.0-rc1", 9), release("nightly", 9)]
    assert update_deps.choose(found, "v1.0.0", NOW) == (None, [])


def test_a_file_replaced_in_an_old_release_restarts_the_wait():
    assert update_deps.choose([release("v2.0.0", 90, 1)], "1.0.0", NOW) == (None, ["v2.0.0"])


# --- What it writes -----------------------------------------------------------

def test_readme_counts_match_the_shipped_rules():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert update_deps.substitute(readme, "README.md", update_deps.readme_counts(CATALOG)) == readme


def test_a_new_reason_for_dropping_rules_needs_a_person():
    with pytest.raises(update_deps.Blocked, match="malformed"):
        update_deps.readme_counts({**CATALOG, "dropped": {**CATALOG["dropped"], "malformed rule": 1}})


def test_changelog_has_one_line_per_dependency():
    text = "# Changelog\n\n## [0.6.0] - 2026-12-25\n\n- Trivy 0.1.0 → 0.2.0.\n"
    text = update_deps.changelog(text, "Trivy", "1.0.0", "1.1.0")
    text = update_deps.changelog(text, "Agent Threat Rules", "v4.0.0", "v4.1.0")
    text = update_deps.changelog(text, "Trivy", "1.1.0", "1.2.0")
    assert text == ("# Changelog\n\n## [Unreleased]\n\n### Dependencies\n- Agent Threat Rules v4.0.0 → v4.1.0.\n"
                    "- Trivy 1.0.0 → 1.2.0.\n\n## [0.6.0] - 2026-12-25\n\n- Trivy 0.1.0 → 0.2.0.\n")


def test_changelog_keeps_what_others_wrote():
    text = "# Changelog\n\n## [Unreleased]\n\n### Fixed\n- A bug.\n\n## [0.6.0]\n"
    text = update_deps.changelog(text, "Trivy", "1.0.0", "1.1.0")
    assert "### Fixed\n- A bug.\n\n### Dependencies\n- Trivy 1.0.0 → 1.1.0.\n\n## [0.6.0]" in text


def trivy_upstream(monkeypatch, licence, archives=update_deps.TRIVY_ARCHIVES):
    monkeypatch.setattr(update_deps, "fetch", lambda url, *a: licence)
    monkeypatch.setattr(update_deps, "TRIVY_LICENSE_SHA256", update_deps.hashlib.sha256(b"reviewed").hexdigest())
    monkeypatch.setattr(update_deps.trivy_tool, "_fetch_trivy_checksums",
                        lambda v: {f"trivy_{v}_{a}": "0" * 64 for a in archives})


def upgrade_trivy(wanted="99.0.0"):
    return update_deps.upgrade("Trivy", update_deps.TRIVY, update_deps.trivy_tool._TRIVY_PIN, wanted,
                               update_deps.update_trivy, NOW)


def test_trivy_upgrade_moves_every_mention(repo, monkeypatch):
    trivy_upstream(monkeypatch, b"reviewed")
    old = update_deps.trivy_tool._TRIVY_PIN
    new, lines, needs_person = upgrade_trivy()
    assert new == "99.0.0" and not needs_person and f"{old} → 99.0.0" in lines[0]
    assert '_TRIVY_PIN = "99.0.0"' in (repo / "server/trivy_tool.py").read_text(encoding="utf-8")
    readme = (repo / "README.md").read_text(encoding="utf-8")
    assert old not in readme and readme.count("99.0.0") >= 3
    # Not `old`: this must also pass on a branch that already carries an upgrade.
    assert re.search(r"^- Trivy \S+ → 99\.0\.0\.$", (repo / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE)


@pytest.mark.parametrize("licence, archives, why", [
    (b"new terms", update_deps.TRIVY_ARCHIVES, "LICENSE"),
    (b"reviewed", update_deps.TRIVY_ARCHIVES[1:], "Linux-64bit"),
])
def test_a_refused_release_changes_nothing(repo, monkeypatch, licence, archives, why):
    trivy_upstream(monkeypatch, licence, archives)
    before = content(repo)
    new, lines, needs_person = upgrade_trivy()
    assert new is None and needs_person and why in lines[-1]
    assert content(repo) == before


def test_a_failure_halfway_is_undone(repo, monkeypatch):
    trivy_upstream(monkeypatch, b"reviewed")
    monkeypatch.setattr(update_deps, "changelog", lambda *a: 1 / 0)
    before = content(repo)
    assert upgrade_trivy()[2] and content(repo) == before


def test_nothing_new_is_not_a_failure(repo, monkeypatch):
    monkeypatch.setattr(update_deps, "releases", lambda r: [release("v999.0.0", 2)])
    before = content(repo)
    new, lines, needs_person = upgrade_trivy(wanted=None)
    assert new is None and not needs_person and "v999.0.0" in lines[-1]
    assert content(repo) == before


# --- Hit rate of new patterns -------------------------------------------------

def rule(rule_id, *patterns, title="t"):
    return {"id": rule_id, "title": title, "severity": "high", "maturity": "test", "mode": "all", "refs": {},
            "path": "rules/a-b/x.yaml", "patterns": [{"field": "content", "re": p, "desc": ""} for p in patterns]}


def test_only_new_patterns_are_counted_each_by_itself():
    before = {"version": "v1", "literals": [], "upstream_rules": 1, "rules": [rule("R1", "alpha")]}
    after = {**before, "rules": [rule("R1", "alpha", "bravo"), rule("R2", "delta", title="@you `x` | [y](z)")]}
    texts = ["alpha", "alpha bravo", "bravo", "nothing"]
    fresh = update_deps.new_patterns(before, after)
    assert [(n, r["id"]) for n, r, _ in update_deps.count_hits(fresh, texts)] == [(2, "R1")]
    report = "\n".join(update_deps.rules_report(before, after, texts))
    assert "2 new patterns, tried on 4 harmless files: 1 match any, **1 match 1% or more**" in report
    assert "⚠️ 2 | R1" in report and "**Rules added: 1**" in report and "**Rules changed: 1**" in report
    assert "`@you 'x' \\| [y](z)`" in report  # inert: no mention, no link


# --- The workflow -------------------------------------------------------------

def test_workflow_may_commit_exactly_what_the_updater_writes():
    text = (ROOT / ".github/workflows/update-deps.yml").read_text(encoding="utf-8")
    allowed = re.compile(re.search(r"grep -vxE '([^']+)'", text)[1])
    assert all(allowed.fullmatch(name) for name in update_deps.TOUCHED)
    assert not allowed.fullmatch("setup.sh") and not allowed.fullmatch(".github/workflows/ci.yml")


def test_the_job_that_runs_new_code_cannot_write():
    text = (ROOT / ".github/workflows/update-deps.yml").read_text(encoding="utf-8")
    prepare, propose = text.split("\n  propose:\n")
    assert "permissions: {}" in prepare and ": write" not in prepare and "persist-credentials: false" in prepare
    assert "pip install" not in propose and "python" not in propose
    assert prepare.index("upload-artifact") < prepare.index("--smoke")
