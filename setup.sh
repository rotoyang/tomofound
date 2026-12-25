#!/bin/bash
# Installs tomofound for every AI client found on this computer.
#
#     curl -fsSL https://raw.githubusercontent.com/rotoyang/tomofound/main/setup.sh | bash
#
# What it does: downloads one release of this repository to ~/.tomofound and adds
# the server to each client's configuration. Nothing is compiled, no Python
# packages are installed, and running it again upgrades in place.
set -euo pipefail

# The release to install. A tag, never `main`: a commit must not reach users
# before a release says so. Bumped by scripts/release.py.
# To try unreleased code on purpose:  TOMOFOUND_REF=main bash setup.sh
TOMOFOUND_REF="${TOMOFOUND_REF:-v0.6.1}"

DATA_ROOT="$HOME/.tomofound"

usage() {
  cat <<'EOF'
Usage: setup.sh [--claude] [--codex] [--gemini] [--uninstall]

  With no option, sets up every client found on this computer.

  --claude      Claude Code and Claude Desktop only
  --codex       Codex (CLI, IDE extension and app) only
  --gemini      Gemini CLI only
  --uninstall   Remove tomofound from every client, and delete
                ~/.tomofound, including saved reports
EOF
}

# Adds, updates or removes the server entry in one client's configuration.
# Anything it cannot parse is left exactly as it was.
edit_config() {  # <json|toml> <file> <add|remove>
  "$PYTHON" - "$1" "$2" "$3" "$PYTHON" "$DATA_ROOT/server/trivy_server.py" <<'PY'
import json, os, re, sys

kind, path, action, python, server = sys.argv[1:]
old = ""
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        old = f.read()
if kind == "json":
    try:
        config = json.loads(old) if old.strip() else {}
        servers = config.setdefault("mcpServers", {})
        if action == "add":
            servers["tomofound"] = {"command": python, "args": [server]}
        else:
            servers.pop("tomofound", None)
    except (ValueError, AttributeError, TypeError):
        sys.exit(f"   ! {path} is not plain JSON; left unchanged. Add the server by hand:\n"
                 f'     "tomofound": {{"command": "{python}", "args": ["{server}"]}}')
    new = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
else:
    # Drop our table and any sub-table of it, keep everything else.
    kept, ours = [], False
    for line in old.splitlines(keepends=True):
        if re.match(r"\s*\[", line):
            ours = re.match(r"\s*\[mcp_servers\.tomofound[\].]", line) is not None
        if not ours:
            kept.append(line)
    new = "".join(kept).rstrip("\n")
    new += "\n" if new else ""
    if action == "add":
        new += ("\n" if new else "") + (
            "[mcp_servers.tomofound]\n"
            f"command = {json.dumps(python)}\n"
            f"args = [{json.dumps(server)}]\n"
            "tool_timeout_sec = 600\n")
if new != old and (action == "add" or old):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    target = os.path.realpath(path)  # keep a config that is a link into a dotfiles repo
    with open(target + ".tomofound", "w", encoding="utf-8") as f:
        f.write(new)
    if os.path.exists(target):
        os.chmod(target + ".tomofound", os.stat(target).st_mode & 0o777)
    os.replace(target + ".tomofound", target)
PY
}

copy_skill() {  # <skills directory>
  mkdir -p "$1/security-scan"
  # Releases up to v0.5.0 named the file security-scan.md.
  cp "$DATA_ROOT/skills/security-scan/SKILL.md" "$1/security-scan/SKILL.md" 2>/dev/null \
    || cp "$DATA_ROOT/skills/security-scan/security-scan.md" "$1/security-scan/SKILL.md"
}

fetch() {
  local tmp source
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064  # expand now: $tmp is local
  trap "rm -rf '$tmp'" EXIT
  if [[ -n "${TOMOFOUND_SOURCE:-}" ]]; then
    source="$TOMOFOUND_SOURCE"  # a local checkout, for development and tests
  else
    if ! curl -fsSL --retry 3 "https://github.com/rotoyang/tomofound/archive/$TOMOFOUND_REF.tar.gz" \
        | tar -xz -C "$tmp" --strip-components 1; then
      echo "❌ Could not download tomofound $TOMOFOUND_REF. Nothing was changed." >&2
      exit 1
    fi
    source="$tmp"
  fi
  mkdir -p "$DATA_ROOT"
  # Replace whole directories, so files of an older version do not linger.
  local dir
  for dir in server skills .claude-plugin; do
    rm -rf "${DATA_ROOT:?}/$dir.new"
    if [[ -d "$source/$dir" ]]; then
      cp -R "$source/$dir" "$DATA_ROOT/$dir.new"
      rm -rf "${DATA_ROOT:?}/$dir"
      mv "$DATA_ROOT/$dir.new" "$DATA_ROOT/$dir"
    fi
  done
  # Left over from versions up to 0.5, which needed Python packages and
  # downloaded the rules separately.
  if [[ -f "$DATA_ROOT/server/mcp_stdio.py" ]]; then
    rm -rf "$DATA_ROOT/venv" "$DATA_ROOT/venv.lock" "$DATA_ROOT/catalogs"
  fi
}

main() {
  local claude="" codex="" gemini="" all=1 uninstall=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --claude) claude=1 all="" ;;
      --codex)  codex=1 all="" ;;
      --gemini) gemini=1 all="" ;;
      --all)    all=1 ;;
      --uninstall) uninstall=1 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
    shift
  done

  local desktop="$HOME/.config/Claude"
  [[ "$(uname)" == "Darwin" ]] && desktop="$HOME/Library/Application Support/Claude"
  local codex_home="${CODEX_HOME:-$HOME/.codex}"

  # Absolute path: apps started from the Dock or a menu do not get the shell's PATH.
  PYTHON="$(command -v python3 || true)"
  if [[ -z "$PYTHON" ]] || ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    echo "❌ tomofound needs Python 3.9 or newer as python3." >&2
    [[ "$(uname)" == "Darwin" ]] && echo "   Install it with:  xcode-select --install" >&2
    exit 1
  fi

  if [[ -n "$uninstall" ]]; then
    [[ -f "$desktop/claude_desktop_config.json" ]] && edit_config json "$desktop/claude_desktop_config.json" remove || true
    [[ -f "$codex_home/config.toml" ]] && edit_config toml "$codex_home/config.toml" remove || true
    [[ -f "$HOME/.gemini/settings.json" ]] && edit_config json "$HOME/.gemini/settings.json" remove || true
    command -v claude >/dev/null && { claude plugin uninstall tomofound@tomofound >/dev/null 2>&1 || true; }
    rm -rf "$codex_home/skills/security-scan" "$HOME/.gemini/skills/security-scan" "$DATA_ROOT"
    echo "✅ tomofound removed. Restart your AI clients."
    exit 0
  fi

  if [[ -n "$all" ]]; then
    if command -v claude >/dev/null || [[ -d "$desktop" ]]; then claude=1; fi
    if command -v codex >/dev/null || [[ -d "$codex_home" ]]; then codex=1; fi
    if command -v gemini >/dev/null || [[ -d "$HOME/.gemini" ]]; then gemini=1; fi
  fi

  echo "Installing tomofound $TOMOFOUND_REF"
  fetch

  local done_any=""
  if [[ -n "$claude" ]]; then
    if [[ -d "$desktop" ]]; then
      edit_config json "$desktop/claude_desktop_config.json" add && {
        echo "✅ Claude Desktop — quit it completely and reopen"; done_any=1; }
    fi
    if command -v claude >/dev/null; then
      # Claude Code gets the plugin, which updates through its own marketplace. `add` also succeeds,
      # without looking for a new version, when the marketplace is there already.
      if { claude plugin marketplace add rotoyang/tomofound; claude plugin marketplace update tomofound; } >/dev/null 2>&1 \
          && { claude plugin install tomofound@tomofound && claude plugin update tomofound@tomofound; } >/dev/null 2>&1; then
        echo "✅ Claude Code — start a new session, then /tomofound:security-scan"; done_any=1
      else
        echo "   ! Claude Code: run  claude plugin install tomofound --marketplace rotoyang/tomofound" >&2
      fi
    fi
  fi
  if [[ -n "$codex" ]]; then
    if [[ -d "$codex_home/plugins/cache/tomofound" ]]; then
      echo "✅ Codex — already installed as a plugin; update it with: codex plugin marketplace upgrade tomofound"; done_any=1
    else
      edit_config toml "$codex_home/config.toml" add && copy_skill "$codex_home/skills" && {
        echo "✅ Codex — start a new session, then \$security-scan"; done_any=1; }
    fi
  fi
  if [[ -n "$gemini" ]]; then
    edit_config json "$HOME/.gemini/settings.json" add && copy_skill "$HOME/.gemini/skills" && {
      echo "✅ Gemini CLI — start a new session"; done_any=1; }
  fi

  if [[ -z "$done_any" ]]; then
    echo "   No AI client was set up. Name one with --claude, --codex or --gemini, or register"
    echo "   this MCP server yourself:  $PYTHON $DATA_ROOT/server/trivy_server.py"
    exit 1
  fi
  echo
  echo "Then ask: \"Is everything I have installed safe?\""
  echo "Trivy (CVE and secret checks, about 50 MB) downloads by itself the first time the server starts."
}

# In a function, so a download cut short runs nothing at all.
main "$@"
