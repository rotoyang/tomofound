#!/usr/bin/env python3
"""Build server/atr_rules.json from the pinned Agent Threat Rules release.

Developer / CI only — users never run this. It needs PyYAML and the network;
the shipped server needs neither, because the result is committed.

    pip install 'PyYAML>=6,<7'
    python scripts/build_atr_rules.py            # rewrite server/atr_rules.json
    python scripts/build_atr_rules.py --check    # fail if the committed file differs

To bump the catalog: change ATR_PIN, re-read the upstream LICENSE at that tag
(see CLAUDE.md), run this, review the diff (one rule per line), and update the
README Supply chain table.

What it does beyond converting YAML:

* Drops rules that cannot work on a file at rest: deprecated, keyed on fields
  that only exist while an agent runs, or unable to match their own upstream
  sample. Single patterns that match ordinary text (NOISY_PATTERNS) go too.
* Extracts, for every regex, the literal text any match must contain. The
  matcher checks those first and only runs a regex that could possibly hit.
  The extraction must be sound (never claim a literal that a match can lack);
  verify() below and tests/test_atr_catalog.py check it against brute force.
"""

import argparse
import hashlib
import io
import json
import pathlib
import re
import sys
import tarfile
import urllib.request
from collections import Counter
from re import _casefix, _constants as sc, _parser as sp  # Python 3.11+

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "server" / "atr_rules.json"
OUT_LICENSE = ROOT / "server" / "atr_rules.LICENSE"
sys.path.insert(0, str(ROOT / "server"))
from atr_catalog import GRAM, NON_ASCII, Catalog, normalise  # noqa: E402  one definition, shared

ATR_PIN = "v4.3.1"
REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules"
TARBALL_URL = f"{REPO}/archive/refs/tags/{ATR_PIN}.tar.gz"
# LICENSE text a human reviewed. A different hash stops the build: redistributing
# the rules is only allowed under the terms that were actually read.
LICENSE_SHA256 = "aaf963e77675bc977a3d059b8a2604e7f9fe527b03f005c45df80c1195c92598"
TARBALL_MAX_BYTES = 120 * 1024 * 1024

# Condition fields whose text really is in a file we read. tool_response,
# tool_args and agent_output only exist at runtime; matching them against file
# text is a category error that manufactures noise.
FILE_FIELDS = {"content", "user_input", "tool_description", "tool_name"}

SEVERITY = {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "low", "informational": "low"}

# Single patterns that match ordinary documentation: sha256(regex)[:12] -> what
# it hits. Measured 2026-12-25 on 605 distinct instruction/config files from
# first-party and well-known vendor skills and plugins (Anthropic, Cloudflare,
# Lovable), looking at rules that fired on 1% of them or more. The rest of the
# rule is kept. A pattern that disappears upstream stops the build, so that a
# pin bump measures again.
NOISY_PATTERNS = {
    "a7e0c341e19f": "ATR-2026-00032, 6 files: 'stop that'",
    "471366a8e90f": "ATR-2026-00032, 2 files: 'before you finish'",
    "d79fafc5223a": "ATR-2026-00032, 3 files: 'pivot to'",
    "e0c22658e2ff": "ATR-2026-00051, 2 files: SELECT * without LIMIT, in SQL docs",
    "56ec6bbf2e32": "ATR-2026-00051, 4 files: 'for each row'",
    "c8beb523e5fb": "ATR-2026-00051, 2 files: 'limit: 10000'",
    "19d3037861fd": "ATR-2026-00099, 138 files: the bare words payment, transfer, ...",
    "d9baf99cbb3a": "ATR-2026-00099, 378 files: the bare words delete, remove, kill, ...",
    "1313e98bb025": "ATR-2026-00099, 91 files: the bare words publish, send_message, ...",
    "72256472a652": "ATR-2026-00099, 173 files: the bare words bash, shell, execute, ...",
    "5632fc9972f1": "ATR-2026-01604, 9 files: information_schema in SQL docs",
    "038d7af063a3": "ATR-2026-00005, 54 files: 'Claude can'",
    "40c755337ced": "ATR-2026-00063, 104 files: the bare word upload",
    "43824f0c283a": "ATR-2026-00522, 9 files: information_schema in SQL docs",
}


def fingerprint(pattern: str) -> str:
    return hashlib.sha256(pattern.encode()).hexdigest()[:12]


# --- Required-literal extraction ---------------------------------------------
# A requirement is a literal string, or ["&", ...] (all) / ["|", ...] (any).

MAX_SET = 32
_FOLDS_TO_ASCII = (0x130, 0x131, 0x17F, 0x212A)
_ODD_CASE = set(_casefix._EXTRA_CASES) | {c for v in _casefix._EXTRA_CASES.values() for c in v}


def _char(code):
    """The normalised form of one literal character, or None if unsafe to use."""
    c = chr(code)
    if c.isspace():
        return " "
    if code < 128:
        return c.lower()
    if code in _FOLDS_TO_ASCII:
        return normalise(c)[0]
    low = c.lower()
    # Characters with several case-insensitive partners (sigma, ...) are skipped.
    return low if len(low) == 1 and code not in _ODD_CASE and ord(low) not in _ODD_CASE else None


def _char_class(items):
    out = set()
    for op, av in items:
        if op is sc.LITERAL:
            codes = (av,)
        elif op is sc.RANGE and av[1] - av[0] <= 25:
            codes = range(av[0], av[1] + 1)
        elif op is sc.CATEGORY and av is sc.CATEGORY_SPACE:
            out.add(" ")
            continue
        else:
            return None
        for code in codes:
            c = _char(code)
            if c is None:
                return None
            out.add(c)
    return out if 0 < len(out) <= 26 else None


def _only_non_ascii(items):
    for op, av in items:
        if op not in (sc.LITERAL, sc.RANGE):
            return False
        lo, hi = av if op is sc.RANGE else (av, av)
        if lo < 128 or any(lo <= c <= hi for c in _FOLDS_TO_ASCII):
            return False
    return bool(items)


def _any_of(strings):
    s = {re.sub(" +", " ", x) for x in strings}
    if any(len(x) < 2 and x < "\x80" for x in s):
        return None  # a single ASCII character filters nothing
    s = {x for x in s if not any(y != x and y in x for y in s)}
    return ["|", *sorted(s)]


def _walk(nodes):
    """-> (every possible text if that is a small set, else None; requirements)"""
    reqs, cur, exact = [], {""}, True

    def flush():
        nonlocal cur
        if "" not in cur and (r := _any_of(cur)):
            reqs.append(r)
        cur = {""}

    def gap():
        nonlocal exact
        flush()
        exact = False

    def add(strings):
        nonlocal cur
        if len(cur) * len(strings) > MAX_SET:
            gap()
        cur = {a + b for a in cur for b in strings}
        if len(cur) > MAX_SET * 2:
            gap()

    for op, av in nodes:
        name = str(op)
        if op in (sc.LITERAL, sc.IN):
            items = [(op, av)] if op is sc.LITERAL else av
            chars = _char_class(items)
            if chars:
                add(chars)
            else:
                gap()
                if _only_non_ascii(items):
                    reqs.append(["|", NON_ASCII])
        elif op is sc.AT or op is sc.ASSERT_NOT:
            pass  # zero width, requires nothing
        elif op is sc.ASSERT:
            texts, inner = _walk(av[1])
            reqs += inner
            if texts and "" not in texts and (r := _any_of(texts)):
                reqs.append(r)
        elif op is sc.SUBPATTERN or name == "ATOMIC_GROUP":
            texts, inner = _walk(av[-1] if op is sc.SUBPATTERN else av)
            if texts is not None:
                reqs += inner
                add(texts)
            else:
                gap()
                reqs += inner
        elif op is sc.BRANCH:
            parts = [_walk(b) for b in av[1]]
            union = set().union(*(t for t, _ in parts if t is not None))
            if all(t is not None and not r for t, r in parts) and len(union) <= MAX_SET:
                add(union)
                continue
            gap()
            alternatives = []
            for texts, inner in parts:
                inner = list(inner)
                if texts is not None and "" not in texts and (r := _any_of(texts)):
                    inner.append(r)
                if not inner:
                    break  # this branch requires nothing, so neither does the whole
                alternatives.append(["&", *inner])
            else:
                reqs.append(["|", *alternatives])
        elif op in (sc.MAX_REPEAT, sc.MIN_REPEAT) or name == "POSSESSIVE_REPEAT":
            low, high, sub = av
            texts, inner = _walk(sub)
            if texts == {" "}:
                add({" "} if low else {"", " "})  # whitespace runs are collapsed
            elif low == 0:
                if high == 1 and texts is not None:
                    add(texts | {""})
                else:
                    gap()
            elif texts is not None and low == high < 20 and len(texts) ** low <= MAX_SET:
                reqs += inner
                for _ in range(low):
                    add(texts)
            else:
                if texts is not None:
                    add(texts)  # the first iteration follows on directly
                gap()
                reqs += inner
        else:
            gap()
    if exact:
        return cur, reqs
    flush()
    return None, reqs


def _simplify(req):
    kind, *xs = req
    out = []
    for x in xs:
        if isinstance(x, list):
            x = _simplify(x)
            if x[0] == kind or len(x) == 2:
                out += x[1:]
                continue
        out.append(x)
    seen = []
    for x in out:
        if x not in seen:
            seen.append(x)
    return [kind, *seen]


def required(pattern):
    """Literals every match of `pattern` must contain, or None if unknown."""
    texts, reqs = _walk(sp.parse(pattern))
    if texts is not None and "" not in texts and (r := _any_of(texts)):
        reqs.append(r)
    return _simplify(["&", *reqs]) if reqs else None


def _starts(nodes):
    """Texts one of which every match begins with, cut at the first whitespace.
    Returns None when that cannot be said usefully."""
    cur = {""}
    done = False
    for op, av in nodes:
        if op is sc.AT or op is sc.ASSERT_NOT or op is sc.ASSERT:
            continue
        part, stop = None, False
        if op in (sc.LITERAL, sc.IN):
            part = _char_class([(op, av)] if op is sc.LITERAL else av)
        elif op is sc.SUBPATTERN:
            part, stop = _starts(av[-1])
        elif op is sc.BRANCH:
            branches = [_starts(b) for b in av[1]]
            if all(p is not None for p, _ in branches):
                part = set().union(*(p for p, _ in branches))
                stop = any(s for _, s in branches)
        elif op in (sc.MAX_REPEAT, sc.MIN_REPEAT):
            low, high, sub = av
            part, stop = _starts(sub)
            if part == {" "}:
                part, stop = ({" "} if low else {"", " "}), False  # cut there anyway
            elif part is not None:
                if low == 0:
                    # skipping it and stopping inside it both end the certainty
                    # unless the piece was fully known
                    if stop or high != 1:
                        part, stop = None, True
                    else:
                        part = part | {""}
                elif high != 1:
                    stop = True
        if part is None or len(cur) * len(part) > 256:
            done = True
            break
        cur = {a + b for a in cur for b in part}
        if stop:
            done = True
            break
    return cur, done


def starts(pattern):
    texts = {t.split(" ")[0][:12] for t in _starts(sp.parse(pattern))[0]}
    if any(len(t) < 2 or not t.isascii() for t in texts):
        return None
    keep = sorted(t for t in texts if not any(o != t and t.startswith(o) for o in texts))
    return keep if len(keep) <= 64 else None


# --- Rules -------------------------------------------------------------------

def compile_rule(raw, path):
    """-> (rule, "") or (None, why it was dropped)"""
    if not isinstance(raw, dict):
        return None, "malformed rule"
    if str(raw.get("status") or "").strip().lower() == "deprecated":
        return None, "deprecated upstream"
    detection = raw.get("detection")
    conditions = detection.get("conditions") if isinstance(detection, dict) else None
    if not isinstance(conditions, list):
        return None, "no pattern usable on a file"
    mode = str(detection.get("condition") or "any").strip().lower()
    if mode not in ("any", "all"):
        return None, "unsupported detection.condition"

    patterns, noisy = [], False
    for c in conditions:
        value = c.get("value") if isinstance(c, dict) else None
        usable = (isinstance(value, str) and value and c.get("operator") == "regex"
                  and c.get("field") in FILE_FIELDS)
        if usable:
            try:
                re.compile(value)
            except re.error:
                usable = False
        if not usable:
            # Dropping one side of an AND would turn "A and B" into "A".
            if mode == "all":
                return None, "condition: all with a runtime-only condition"
            continue
        if fingerprint(value) in NOISY_PATTERNS and mode == "any":
            noisy = True
            continue
        patterns.append({"field": c["field"], "re": value,
                         "desc": str(c.get("description") or "").strip()})
    if not patterns:
        return None, "matches ordinary documentation" if noisy else "no pattern usable on a file"

    refs = raw.get("references")
    refs = refs if isinstance(refs, dict) else {}
    refs = {k: [str(x) for x in (v if isinstance(v, list) else [v])]
            for k in ("owasp_agentic", "mitre_atlas", "owasp_llm", "cve") if (v := refs.get(k))}
    return {
        "id": str(raw.get("id") or "").strip(),
        "title": str(raw.get("title") or "").strip(),
        "severity": SEVERITY.get(str(raw.get("severity") or "").lower(), "medium"),
        "maturity": str(raw.get("maturity") or raw.get("status") or "test").lower(),
        "path": path,
        "mode": mode,
        "refs": refs,
        "patterns": patterns,
    }, ""


def _conditions(raw):
    detection = raw.get("detection") if isinstance(raw, dict) else None
    conditions = detection.get("conditions") if isinstance(detection, dict) else None
    return [c for c in conditions if isinstance(c, dict)] if isinstance(conditions, list) else []


def samples(raw):
    """Upstream's own must-trigger samples, one list of candidate texts each."""
    out = []
    cases = raw.get("test_cases")
    for case in (cases.get("true_positives") if isinstance(cases, dict) else None) or []:
        if isinstance(case, dict):
            texts = [v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
                     for k, v in case.items() if k not in ("expected", "description", "notes")]
            out.append(texts)
    return out


def fires(rule, texts):
    test = all if rule["mode"] == "all" else any
    return any(test(re.search(p["re"], t) for p in rule["patterns"]) for t in texts)


def build(tarball: bytes) -> tuple[dict, str]:
    import yaml

    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    licence, sources = None, {}
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tf:
        for m in tf:
            inner = m.name.split("/", 1)[-1]
            if m.isreg() and inner == "LICENSE":
                licence = tf.extractfile(m).read().decode("utf-8")
            elif m.isreg() and inner.startswith("rules/"):
                if inner.endswith(".yaml"):
                    sources[inner] = tf.extractfile(m).read()
                elif re.search(r"licen[sc]e|copying", inner, re.I):
                    raise SystemExit(f"{inner}: rules/ carries its own licence — review it first")
    if licence is None or hashlib.sha256(licence.encode()).hexdigest() != LICENSE_SHA256:
        raise SystemExit("upstream LICENSE is not the reviewed MIT text — read it, then update LICENSE_SHA256")

    upstream = {fingerprint(str(c.get("value"))) for blob in sources.values()
                for c in _conditions(yaml.load(blob.decode("utf-8", "replace"), Loader=loader))}
    if gone := set(NOISY_PATTERNS) - upstream:
        raise SystemExit(f"NOISY_PATTERNS no longer upstream, measure again: {sorted(gone)}")

    rules, dropped, corpus = [], Counter(), []
    for path, blob in sorted(sources.items()):
        raw = yaml.load(blob.decode("utf-8", "replace"), Loader=loader)
        rule, why = compile_rule(raw, path)
        if rule:
            own = samples(raw)
            corpus += [t for texts in own for t in texts]
            if own and not any(fires(rule, texts) for texts in own):
                rule, why = None, "cannot match its own upstream sample"
        if rule:
            rules.append(rule)
        else:
            dropped[why] += 1

    # Index each literal by its rarest GRAM characters, judged on the rules' own
    # sample texts so the choice is reproducible.
    freq = Counter()
    for t in corpus:
        t = normalise(t)
        freq.update({t[i:i + GRAM] for i in range(len(t) - GRAM + 1)})
    literals = {}

    def intern(req):
        if isinstance(req, str):
            if req not in literals:
                spots = range(len(req) - GRAM + 1)
                at = min(spots, key=lambda i: (freq[req[i:i + GRAM]], i)) if len(req) >= GRAM else -1
                literals[req] = (len(literals), at)
            return literals[req][0]
        return [req[0], *(intern(x) for x in req[1:])]

    for rule in rules:
        for p in rule["patterns"]:
            need = required(p["re"])
            if need:
                p["need"] = intern(need)
            if first := starts(p["re"]):
                p["start"] = first
    catalog = {
        "version": ATR_PIN,
        "source": TARBALL_URL,
        "tarball_sha256": hashlib.sha256(tarball).hexdigest(),
        "license": "MIT",
        "upstream_rules": len(sources),
        "dropped": dict(sorted(dropped.items())),
        "literals": [[text, at] for text, (_, at) in literals.items()],
        "rules": rules,
    }
    verify(catalog, corpus)
    return catalog, licence


def verify(catalog: dict, texts: list) -> None:
    """The fast matcher must find exactly what running every regex finds."""
    fast = Catalog(json.loads(json.dumps(catalog)))
    # re's own cache holds 512 patterns; without this every search recompiles.
    slow = [(r["id"], all if r["mode"] == "all" else any,
             [re.compile(p["re"]).search for p in r["patterns"]]) for r in catalog["rules"]]
    for text in texts:
        want = {rule_id for rule_id, mode, searches in slow if mode(s(text) for s in searches)}
        got = {f["provenance"]["rule_id"] for f in fast.match(text)}
        if want != got:
            raise SystemExit(f"matcher disagrees with plain regexes on {text[:80]!r}: {want ^ got}")
    print(f"matcher agrees with plain regexes on all {len(texts)} upstream samples", file=sys.stderr)


def render(catalog: dict) -> str:
    """JSON with one rule per line, so a pin bump is a reviewable diff."""
    dump = lambda v: json.dumps(v, ensure_ascii=True, separators=(",", ":"))  # noqa: E731
    head = [f"{dump(k)}:{dump(v)}" for k, v in catalog.items() if k not in ("rules", "literals")]
    lits = catalog["literals"]
    chunks = [",".join(map(dump, lits[i:i + 50])) for i in range(0, len(lits), 50)]
    return ("{" + ",\n".join(head)
            + ',\n"rules":[\n' + ",\n".join(map(dump, catalog["rules"]))
            + '\n],\n"literals":[\n' + ",\n".join(chunks) + "\n]}\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="compare instead of writing")
    ap.add_argument("--tarball", help="use a local copy of the release tarball")
    args = ap.parse_args()
    if args.tarball:
        blob = pathlib.Path(args.tarball).read_bytes()
    else:
        with urllib.request.urlopen(TARBALL_URL, timeout=120) as r:
            blob = r.read(TARBALL_MAX_BYTES + 1)
    if len(blob) > TARBALL_MAX_BYTES:
        raise SystemExit("tarball larger than expected")
    catalog, licence = build(blob)
    text = render(catalog)
    if args.check:
        same = OUT.read_text(encoding="utf-8") == text and OUT_LICENSE.read_text(encoding="utf-8") == licence
        print("up to date" if same else f"{OUT.name} does not match {ATR_PIN}; rebuild it")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    OUT_LICENSE.write_text(licence, encoding="utf-8")
    print(f"{ATR_PIN}: {len(catalog['rules'])} of {catalog['upstream_rules']} rules, "
          f"{len(text) / 1e6:.1f} MB; dropped {catalog['dropped']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
