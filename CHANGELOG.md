# Changelog

## [Unreleased]

Compared with v0.5.0. **Verdicts will differ from earlier versions**, see *Scoring*.

### Install
- Claude Code: `claude plugin install tomofound --marketplace rotoyang/tomofound`.
- Codex: `codex plugin marketplace add rotoyang/tomofound`, then `codex plugin add tomofound@tomofound`.
- Claude Desktop: `tomofound.mcpb`, attached to each release. No configuration file to edit and no skill to drag in; the server brings its own instructions.
- `setup.sh` works on macOS and Linux, sets up the clients it finds, registers the server for Gemini CLI too (before, only the skill was copied), and has `--uninstall`. It no longer overwrites a configuration file it cannot parse.
- No virtualenv, `pip install` or rule download. The server uses the Python standard library only and runs on Python 3.9, so macOS's own Python is enough. This removes the `mcp` SDK, PyYAML and their transitive dependencies.
- Agent Threat Rules (v3.5.11 → v4.3.1) ship with the code, so `atr_update` and stale catalogs are gone.
- Trivy (0.72.0 → 0.76.2) downloads in the background when the server first starts, and an interrupted download resumes in the next session.

### Scanning
- One tool, `scan`, runs everything; `review` records decisions and `read_file` opens files. They replace 22 tools and an 800-line checklist.
- About 200 times faster on 750 real files (4 cores): 467 s → 2.5 s, and 0.4 s when scanned again. v0.5 gave up after 30 seconds and skipped the rest.
- Each file is checked in a separate process that is stopped after 20 seconds, so a file built to stall regexes is reported instead of hanging the scan.
- Also scans `dist/`, `build/` and hidden directories, code files with the ATR rules, Claude Desktop extensions, `~/.agents/skills`, and `.mcpb`, `.dxt` and `.skill` archives.
- `python3 trivy_server.py scan <target>` for terminals and CI.

### Scoring
- A pattern match no longer raises the score until it is confirmed in review (#41, #42). Before, scanning a repository that *describes* attacks always gave 100/100 AVOID.
- Dismissals need a reason, appear in the report and are remembered for the exact file content.
- All CVEs of one package version are one finding, and CVEs alone reach at most HIGH RISK.
- A scan in which a check could not run says INCOMPLETE instead of SAFE.

### Removed checks
- 196 of 844 ATR rules that cannot work on files, and 12 single patterns in other rules that match ordinary text. The README lists the reasons and what it costs.
- OSV lookups by package name without a version, which returned every advisory ever filed.
- Trust tiers. "Verified" was derived from a directory name, which anyone can choose, and skipped most checks.

### Security
- The unpacked Trivy binary's hash is recorded at install and checked before each use. A managed copy that was altered or is off the pin is replaced; one on `PATH` is left alone (#40).
- `read_file` is limited to scanned files and extension directories, and withholds credential values. `~/.claude.json` is no longer readable.
- Links in a scanned repository that lead outside it are reported, not followed.

### Fixed
- A second scan skipped unchanged files without repeating what had been found in them, so an infected tree looked clean the second time.
- The prompt was named `security_scan` and the skill `security-scan`, which produced "unknown skill" in some clients. Both are `security-scan` now.
