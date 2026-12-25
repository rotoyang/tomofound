#!/usr/bin/env python3
"""Build dist/tomofound.mcpb, the one-click extension for Claude Desktop.

An .mcpb is a zip with a manifest. Double-click it, or drop it on Settings >
Extensions. The release workflow attaches it to each GitHub release.
"""

import json
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
import trivy_server  # noqa: E402

CONTENTS = ["server/*.py", "server/atr_rules.*", "skills/security-scan/SKILL.md",
            ".claude-plugin/plugin.json", "LICENSE"]


def manifest() -> dict:
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    entry = "server/trivy_server.py"
    return {
        "manifest_version": "0.3",
        "name": plugin["name"],
        "display_name": "tomofound security scanner",
        "version": plugin["version"],
        "description": plugin["description"],
        "author": plugin["author"],
        "repository": {"type": "git", "url": plugin["repository"]},
        "license": plugin["license"],
        "server": {
            "type": "python",
            "entry_point": entry,
            "mcp_config": {"command": "python3", "args": ["${__dirname}/" + entry]},
        },
        "tools": [{"name": n, "description": t["spec"]["title"]} for n, t in trivy_server.TOOLS.items()],
        "compatibility": {"platforms": ["darwin", "linux"], "runtimes": {"python": ">=3.9"}},
    }


def main() -> None:
    out = ROOT / "dist" / "tomofound.mcpb"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest(), indent=2))
        for pattern in CONTENTS:
            for path in sorted(ROOT.glob(pattern)):
                zf.write(path, path.relative_to(ROOT).as_posix())
    print(f"{out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
