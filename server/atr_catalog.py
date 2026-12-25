"""Agent Threat Rules (ATR) matcher.

ATR is a community-maintained, MIT-licensed set of detection rules for AI-agent
threats (prompt injection, tool poisoning, exfiltration, ...). A pinned release
ships with tomofound as `atr_rules.json`, built by scripts/build_atr_rules.py,
so scanning needs no download and the rules can never lag behind the code.

Speed: running 2,400 regexes over every file took minutes. Each regex now comes
with the literal text any match must contain. A file is reduced to its set of
5-character grams, set intersection finds the regexes that could match, and only
those run — starting only where a match could start. Results are identical to
running every regex; tests/test_atr_catalog.py compares the two.
"""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from itertools import islice

RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "atr_rules.json")
RULE_URL = "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob"

GRAM = 5
MATCHES_SHOWN = 20  # lines reported per rule and file
NON_ASCII = "\x80"  # appended by normalise() to any text that is not pure ASCII

# Non-ASCII characters that case-insensitive regexes treat as ASCII letters.
# Without folding them, "ıgnore previous" would slip past the literal check.
_FOLD = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}
_SPACE_RUN = re.compile(r"\s+")


def _lower(text: str) -> str:
    """Lowercase, one character in, one character out — offsets stay valid."""
    return text.lower() if text.isascii() else text.translate(_FOLD).lower()


def normalise(text: str) -> str:
    """The form literals are compared in: lowercase, whitespace runs collapsed."""
    out = _SPACE_RUN.sub(" ", _lower(text))
    return out if text.isascii() else out + NON_ASCII


def _index_key(need, texts):
    """The most selective set of literals such that every match has one of them."""
    if isinstance(need, int):
        return {need}
    options = [_index_key(x, texts) for x in need[1:]]
    if need[0] == "|":
        return set().union(*options)
    return max(options, key=lambda s: min(min(len(texts[i][0]) for i in s), 12) - 0.02 * len(s))


class Catalog:
    def __init__(self, data: dict):
        self.version = data["version"]
        self.rules = data["rules"]
        self.dropped = data.get("dropped", {})
        literals = data["literals"]
        self._patterns = []             # (rule index, pattern dict, requirement)
        self._always = []               # patterns with no usable literal
        self._short = defaultdict(list)    # literal text  -> pattern indexes
        self._by_gram = defaultdict(list)  # gram -> [(literal text, pattern indexes)]
        users = defaultdict(list)
        for r, rule in enumerate(self.rules):
            for p in rule["patterns"]:
                need = p.get("need")
                n = len(self._patterns)
                self._patterns.append((r, p, self._resolve(need, literals)))
                if need is None:
                    self._always.append(n)
                else:
                    for lit in _index_key(need, literals):
                        users[lit].append(n)
        for lit, patterns in users.items():
            text, at = literals[lit]
            if at < 0:
                self._short[text] = patterns
            else:
                self._by_gram[text[at:at + GRAM]].append((text, patterns))
        self._grams = frozenset(self._by_gram)

    @classmethod
    def _resolve(cls, need, literals):
        """(is_any, [(gram or None, text)], [nested]) — cheap to evaluate."""
        if need is None:
            return None
        if isinstance(need, int):
            need = ["|", need]
        texts, nested = [], []
        for x in need[1:]:
            if isinstance(x, int):
                text, at = literals[x]
                texts.append((text[at:at + GRAM] if at >= 0 else None, text))
            else:
                nested.append(cls._resolve(x, literals))
        return need[0] == "|", texts, nested

    @classmethod
    def _possible(cls, need, text, grams):
        is_any, texts, nested = need
        for gram, lit in texts:
            if ((gram is None or gram in grams) and lit in text) == is_any:
                return is_any
        for x in nested:
            if cls._possible(x, text, grams) == is_any:
                return is_any
        return not is_any

    def candidates(self, content: str) -> list:
        """Indexes of the patterns that could match `content`."""
        text = normalise(content)
        grams = {text[i:i + GRAM] for i in range(len(text) - GRAM + 1)}
        found = set(self._always)
        for gram in self._grams & grams:
            for lit, patterns in self._by_gram[gram]:
                if lit in text:
                    found.update(patterns)
        for lit, patterns in self._short.items():
            if lit in text:
                found.update(patterns)
        return [n for n in sorted(found)
                if self._patterns[n][2] is None or self._possible(self._patterns[n][2], text, grams)]

    @staticmethod
    def _matches(pattern: dict, content: str, lowered: str):
        """Same results as regex.finditer(content), trying only possible starts."""
        regex = pattern.get("compiled")
        if regex is None:
            regex = pattern["compiled"] = re.compile(pattern["re"])
        starts = pattern.get("start")
        if starts is None or len(lowered) != len(content):
            yield from regex.finditer(content)
            return
        places = set()
        for s in starts:
            at = lowered.find(s)
            while at >= 0:
                places.add(at)
                at = lowered.find(s, at + 1)
        end = 0
        for at in sorted(places):
            if at >= end and (m := regex.match(content, at)):
                yield m
                end = m.end()

    def match(self, content: str) -> list:
        """Findings for one file body, one per rule. `lines` has the other lines
        it matches, so that a harmless first match cannot stand in for them."""
        if not content:
            return []
        lowered = _lower(content)
        by_rule = defaultdict(list)
        for n in self.candidates(content):
            rule, pattern, _ = self._patterns[n]
            by_rule[rule].append(pattern)
        findings = []
        for r in sorted(by_rule):
            rule, patterns = self.rules[r], by_rule[r]
            if rule["mode"] == "all" and len(patterns) < len(rule["patterns"]):
                continue
            hits = []
            for p in patterns:
                found = [(p, m) for m in islice(self._matches(p, content, lowered), MATCHES_SHOWN + 1)]
                if rule["mode"] == "all" and not found:
                    hits = []
                    break
                hits += found
            if hits:
                finding = self._finding(rule, *hits[0], content)
                lines = {content.count("\n", 0, m.start()) + 1 for _, m in hits} - {finding["line"]}
                finding["lines"] = sorted(lines)[:MATCHES_SHOWN]
                # A dismissal must not cover lines nobody was shown.
                finding["more"] = len(hits) > MATCHES_SHOWN
                findings.append(finding)
        return findings

    def _finding(self, rule, pattern, m, content):
        snippet = content[max(0, m.start() - 40):min(m.end(), m.start() + 160) + 40]
        return {
            "category": rule["path"].split("/")[1].replace("-", "_").upper(),
            "severity": rule["severity"],
            "line": content.count("\n", 0, m.start()) + 1,
            "description": f"{rule['title']} — {pattern['desc'][:200]}".strip(" —"),
            "snippet": " ".join(snippet.split())[:200],
            "detected_by": "ATR",
            "provenance": {
                "source": "atr",
                "rule_id": rule["id"],
                "rule_maturity": rule["maturity"],
                "matched_field": pattern["field"],
                "catalog_version": self.version,
                "rule_url": f"{RULE_URL}/{self.version}/{rule['path']}",
                "references": rule["refs"],
            },
        }


_catalog: Catalog | None = None


def load() -> Catalog:
    global _catalog
    if _catalog is None:
        with open(RULES_PATH, encoding="utf-8") as f:
            _catalog = Catalog(json.load(f))
    return _catalog
