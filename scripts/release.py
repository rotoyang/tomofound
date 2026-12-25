#!/usr/bin/env python3
"""Set the release version everywhere it is written.

    python scripts/release.py 0.6.0     # then commit, merge, tag v0.6.0 on that commit
    python scripts/release.py --check   # do all places agree?
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
# file -> the text around the version; {} is where it goes
PLACES = {
    "setup.sh": 'TOMOFOUND_REF="${{TOMOFOUND_REF:-v{}}}"',
    ".claude-plugin/plugin.json": '"version": "{}"',
    ".claude-plugin/marketplace.json": '"ref": "v{}"',
    ".codex-plugin/plugin.json": '"version": "{}"',
}
VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?"


def _pattern(template: str) -> str:
    before, after = template.format("\0").split("\0")
    return f"({re.escape(before)})({VERSION})({re.escape(after)})"


def current() -> dict:
    found = {}
    for name, template in PLACES.items():
        hits = re.findall(_pattern(template), (ROOT / name).read_text(encoding="utf-8"))
        if len(hits) != 1:
            raise SystemExit(f"{name}: expected one version, found {len(hits)}")
        found[name] = hits[0][1]
    return found


def main(arg: str) -> int:
    if arg == "--check":
        found = current()
        for name, version in found.items():
            print(f"{version}  {name}")
        return int(len(set(found.values())) != 1)
    if not re.fullmatch(VERSION, arg):
        print(__doc__)
        return 2
    current()
    for name, template in PLACES.items():
        path = ROOT / name
        text = path.read_text(encoding="utf-8")
        path.write_text(re.sub(_pattern(template), rf"\g<1>{arg}\g<3>", text), encoding="utf-8")
    print(f"Set to {arg}. Next: update CHANGELOG.md, merge, then publish release v{arg} on the merge commit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) == 2 else ""))
