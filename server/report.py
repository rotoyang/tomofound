"""Scoring, and the three report files (Markdown, JSON, SARIF)."""

from __future__ import annotations

import json
import os

import intake

SEVERITIES = ("critical", "high", "medium", "low")
WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1}
ICONS = {"critical": "🔴", "high": "🟠", "medium": "⚠️", "low": "🔵"}
# An outdated dependency is a reason to upgrade, not proof of malice, so CVEs
# alone never add up to AVOID.
CVE_CAP = 50

VERDICTS = {
    "SAFE": ("✅ SAFE", "nothing found that needs action"),
    "INCOMPLETE": ("⏳ INCOMPLETE", "nothing found so far, but some checks did not run — see Coverage"),
    "NEEDS_REVIEW": ("🔍 NEEDS REVIEW", "nothing proven, but some matches or key files still need a look"),
    "CAUTION": ("🔵 CAUTION", "look at the findings before relying on this"),
    "HIGH_RISK": ("⚠️ HIGH RISK", "fix or remove the flagged items before further use"),
    "AVOID": ("🚫 AVOID", "do not install, or uninstall now"),
}


def counts_now(f: dict) -> bool:
    """Does this finding count toward the score? Text that describes an attack
    matches the same pattern as text that performs one, so a pattern match is
    only a lead: it counts once a reviewer confirms it. Known CVEs, stored
    secrets and file permissions are facts and count straight away."""
    return f["state"] == "confirmed" or (f["state"] == "open" and f["evidence"] == "strong")


def assess(scan: dict) -> dict:
    """The score (0-100) and verdict for a scan."""
    counted = [f for f in scan["findings"] if counts_now(f)]
    pending = [f for f in scan["findings"] if f["state"] == "open" and not counts_now(f)]
    cves = sum(WEIGHTS[f["severity"]] for f in counted if f["category"] == "SUPPLY_CHAIN")
    rest = sum(WEIGHTS[f["severity"]] for f in counted if f["category"] != "SUPPLY_CHAIN")
    score = min(100, min(cves, CVE_CAP) + rest)
    if any(f["state"] == "confirmed" and f["severity"] == "critical" for f in counted):
        score = max(score, 75)  # somebody checked, and it is critical

    incomplete = any(not s.get("minor") for s in scan["skipped"])
    if score > 50:
        verdict = "AVOID"
    elif score > 15:
        verdict = "HIGH_RISK"
    elif pending or (scan["external"] and scan["to_read"]):
        verdict = "NEEDS_REVIEW"
    elif score:
        verdict = "CAUTION"
    elif incomplete:
        verdict = "INCOMPLETE"
    else:
        verdict = "SAFE"
    badge, meaning = VERDICTS[verdict]
    if incomplete and verdict != "INCOMPLETE":
        meaning += "; some checks did not run, see Coverage"
    return {
        "verdict": verdict,
        "badge": badge,
        "meaning": meaning,
        "score": score,
        "incomplete": incomplete,
        "counted": {s: sum(f["severity"] == s for f in counted) for s in SEVERITIES},
        "to_review": len(pending),
        "dismissed": sum(f["state"] == "dismissed" for f in scan["findings"]),
    }


def _md(text) -> str:
    """Scanned text shown in a report must not render as markup or links."""
    text = " ".join(str(text).split())
    for a, b in (("&", "&amp;"), ("<", "&lt;"), ("`", "'"), ("|", "\\|"), ("[", "\\["), ("*", "\\*")):
        text = text.replace(a, b)
    return text


def _code(text) -> str:
    """The same for text shown between backticks, where nothing can be escaped."""
    return " ".join(str(text).split()).replace("`", "'")


def display_path(scan: dict, path: str) -> str:
    """Relative to the scanned directory, or to ~ for installed extensions.
    read_file accepts both forms."""
    path = intake.show(path)
    if scan["external"]:
        base = intake.show(scan["roots"][0])
        return os.path.relpath(path, base) if path.startswith(base + os.sep) else path
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def markdown(scan: dict) -> str:
    a = assess(scan)
    out = [
        f"# 🛡 Security scan — {scan['started']}",
        "",
        f"**{a['badge']}** · risk score `{a['score']}/100` — {a['meaning']}",
        "",
        f"**Target:** {_md(scan['target'])}  ",
        f"**Looked at:** {scan['stats']['files']} files, {scan['stats']['items']} item(s), "
        f"{scan['stats']['seconds']} s  ",
        f"**Checks:** {'; '.join(scan['checks'])}",
        "",
        "| | " + " | ".join(f"{ICONS[s]} {s}" for s in SEVERITIES) + " | 🔍 to review | dismissed |",
        "|---|---|---|---|---|---|---|",
        "| findings | " + " | ".join(str(a["counted"][s]) for s in SEVERITIES)
        + f" | {a['to_review']} | {a['dismissed']} |",
        "",
    ]

    def section(title, findings, note=""):
        if not findings:
            return
        out.extend([f"## {title}", ""])
        if note:
            out.extend([note, ""])
        by_item = {}
        for f in findings:
            by_item.setdefault(f["item"], []).append(f)
        for item, group in by_item.items():
            out.extend([f"### {_md(item)}", ""])
            for f in group:
                where = display_path(scan, f["file"]) + (f":{f['line']}" if f["line"] else "")
                out.append(f"- {ICONS[f['severity']]} **{f['severity']}** · {_md(f['category'])} · `{_code(where)}`  ")
                out.append(f"  {_md(f['description'])}  ")
                if f.get("snippet"):
                    out.append(f"  <code>{_md(f['snippet'])}</code>  ")
                if f.get("lines"):
                    out.append(f"  Also on line {', '.join(map(str, f['lines']))}{' and more' if f.get('more') else ''}  ")
                if f.get("reason"):
                    out.append(f"  *Reviewer:* {_md(f['reason'])}  ")
                if f.get("also_in"):
                    out.append(f"  Same content in {len(f['also_in'])} other place(s).  ")
                source = f["detected_by"]
                if p := f.get("provenance"):
                    source += f" [{p['rule_id']}]({p['rule_url']}), rule maturity: {p['rule_maturity']}"
                out.append(f"  Found by {source}")
            out.append("")

    fs = scan["findings"]
    section("Findings", [f for f in fs if counts_now(f)])
    section("To review", [f for f in fs if f["state"] == "open" and not counts_now(f)],
            "Pattern matches. A document about attacks matches the same rules as an attack, so these "
            "do not count toward the score until a reviewer confirms them.")
    section("Dismissed", [f for f in fs if f["state"] == "dismissed"],
            "Judged harmless in review. Listed so that you can disagree.")
    out.extend(["## Coverage", ""])
    if scan["skipped"]:
        out += [f"- `{_code(display_path(scan, s['target']))}` — {_md(s['reason'])}" for s in scan["skipped"]]
    else:
        out.append("Every file was checked. (Images, fonts, audio, video and PDF are not looked at.)")
    out += ["", "Regexes and an AI reviewer can both miss things. SAFE means nothing was found, "
            "not that nothing is there.", ""]
    return "\n".join(out)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def sarif(scan: dict) -> dict:
    rules, results = {}, []
    for f in scan["findings"]:
        rules.setdefault(f["rule"], {
            "id": f["rule"],
            "shortDescription": {"text": f["category"].replace("_", " ").title()},
            "properties": {"tags": ["security", f["category"]]},
        })
        uri = display_path(scan, f["file"]) if scan["external"] else f["file"]
        location = {"artifactLocation": {"uri": uri.replace(os.sep, "/")}}
        if f["line"]:
            location["region"] = {"startLine": f["line"]}
        result = {
            "ruleId": f["rule"],
            "level": _SARIF_LEVEL[f["severity"]],
            "kind": "fail" if counts_now(f) else "review",
            "message": {"text": f["description"]},
            "locations": [{"physicalLocation": location}],
            "properties": {"severity": f["severity"], "state": f["state"]},
        }
        if result["kind"] == "review":
            result["level"] = "none"  # required by SARIF for anything but "fail"
        if f["state"] == "dismissed":
            result["suppressions"] = [{"kind": "external", "justification": f.get("reason", "")}]
        results.append(result)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "tomofound",
                                "informationUri": "https://github.com/rotoyang/tomofound",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


def write(scan: dict, folder: str) -> dict:
    """Write report.md/.json/.sarif into `folder`; -> their paths."""
    os.makedirs(folder, exist_ok=True)
    texts = {
        "json": json.dumps({**scan, "assessment": assess(scan)}, ensure_ascii=False, indent=1),
        "md": markdown(scan),
        "sarif": json.dumps(sarif(scan), ensure_ascii=False, indent=1),
    }
    paths = {}
    for ext, text in texts.items():
        paths[ext] = os.path.join(folder, f"report.{ext}")
        with open(paths[ext] + ".tmp", "w", encoding="utf-8", errors="backslashreplace") as f:
            f.write(text)
        os.replace(paths[ext] + ".tmp", paths[ext])
    return paths
