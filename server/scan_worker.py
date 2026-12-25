"""Child process that runs the pattern checks, one file per line of JSON.

A separate process because a hostile file can make a regex run for hours, and
Python cannot interrupt one. The parent kills this process instead and reports
the file as not scanned. It also lets a scan use every CPU core.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atr_catalog  # noqa: E402
import python_analyzer  # noqa: E402


def check(kind: str, text: str) -> list:
    if kind == "python":
        return python_analyzer.analyze_source(text)
    return atr_catalog.load().match(text)


def main() -> None:
    out = sys.stdout
    for line in sys.stdin.buffer:
        job = json.loads(line)
        try:
            reply = {"findings": check(job["kind"], job["text"])}
        except Exception as e:  # noqa: BLE001 — one odd file must not end the scan
            reply = {"error": f"{type(e).__name__}: {e}"}
        out.write(json.dumps(reply) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
