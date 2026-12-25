# tomofound

> *tomo* (友) — friend, ally · *found* — to discover, to establish

We are entering an era where AI assistants do not work alone. They call tools, run plugins, load skills, and extend their reach through connectors built by developers around the world. This power is extraordinary — and so is the trust we place in it every time we install an extension.

**tomofound** was born from a simple belief: no one should have to navigate that trust alone.

The name carries two meanings at once. *Tomo* (友) is the Japanese word for friend — an ally who walks beside you, watches your back, and tells you the truth. *Found* speaks to discovery and to building something that lasts. Together they describe what this tool aspires to be: not a gatekeeper, but a companion that surveys the landscape with you, flags what it finds, and helps you decide with confidence.

Security has always been a collective endeavor. The threat intelligence here — ATR detection rules, CVE databases, security advisories — exists because countless researchers shared what they discovered. This project exists because contributors gave their time and judgment. Every new threat pattern added, every edge case reported, every idea offered makes the next user a little safer.

If you work with AI tools and care about the people who use them, **you are already part of this**. Open an issue. Propose a rule. Share a finding. The more voices that join, the stronger the signal becomes — and the safer AI becomes for everyone.

---

Security scanner for AI tool plugins, skills and MCP servers.

It checks what you have installed for Claude, Codex/ChatGPT and Gemini, or something you are about to install, for secrets, backdoors, data exfiltration, known CVEs, prompt injection and tool poisoning. You get a verdict, a 0–100 risk score and a report.

> *Is this safe? https://github.com/someone/some-plugin*

## Install

You need Python 3.9 or newer as `python3`. macOS's own (`xcode-select --install`) is enough. No Python packages are installed.

| You use | Do this |
|---|---|
| **Claude Code** 2.1.292+ | `claude plugin install tomofound --marketplace rotoyang/tomofound` |
| **Codex** (CLI, IDE extension) | `codex plugin marketplace add rotoyang/tomofound`<br>`codex plugin add tomofound@tomofound` |
| **Claude Desktop** | Download `tomofound.mcpb` from the [latest release](https://github.com/rotoyang/tomofound/releases/latest) and open it |
| **All of them at once**, or Gemini CLI | `curl -fsSL https://raw.githubusercontent.com/rotoyang/tomofound/main/setup.sh \| bash` |

Then start a new session. The plugin and the `.mcpb` are available from v0.6.0 on.

- `setup.sh` runs on macOS and Linux and sets up only the clients it finds. `--claude`, `--codex` or `--gemini` limits it to one. Windows is not supported yet.
- Trivy, which does the CVE and stored-secret checks, downloads by itself in the background the first time the server starts (about 50 MB). Its CVE database follows with the first scan that includes dependencies, and takes about 1.9 GB of disk. A `trivy` already on your `PATH` is used instead. Set `TOMOFOUND_NO_DOWNLOADS=1` to prevent the download.
- **ChatGPT on the web or phone** cannot start a program on your computer, so it cannot run tomofound. Use Codex on your computer instead.

**Update:** `claude plugin marketplace update tomofound && claude plugin update tomofound@tomofound` (without the first command, Claude Code reports the version it has as the latest), `codex plugin marketplace upgrade tomofound`, the new `.mcpb`, or run `setup.sh` again. Rules and code always arrive together; there is nothing else to refresh.

**Uninstall:** remove the plugin or extension in the client, or run `setup.sh` with `--uninstall` (`curl … | bash -s -- --uninstall`), which also deletes `~/.tomofound` with your saved reports.

<details>
<summary>Coming from v0.5 or older</summary>

- Remove the `security-scan` skill you once dragged into Claude Desktop (**Settings → Customize → Skills**). It is a copy of the old checklist; the server now brings its own instructions.
- If you registered the server in Claude Code yourself and now use the plugin, drop the old entry: `claude mcp remove tomofound --scope user`.
- `setup.sh` deletes the old `~/.tomofound/venv` and `~/.tomofound/catalogs`. Reports are kept.

</details>

## Use

Ask in your own words, or call the skill:

| Client | Command |
|---|---|
| Claude Code | `/tomofound:security-scan <target>` |
| Codex | `$security-scan <target>` |
| Claude Desktop | just ask, or pick **security-scan** from the **+** menu |

| Target | Scans |
|---|---|
| *(nothing)* | everything installed for Claude, Codex and Gemini |
| `claude`, `codex`, `gemini` | one client |
| `https://github.com/owner/repo` | a repository, before you install it |
| `~/Downloads/thing` | a folder |
| `thing.zip`, `.mcpb`, `.skill`, `.dxt`, or an https URL to one | an archive |

From a terminal or in CI, without an AI:

```bash
python3 ~/.tomofound/server/trivy_server.py scan ./my-plugin
```

Exit code 0 is SAFE or CAUTION, 1 is HIGH RISK or AVOID, 3 means some matches still need a person or a check did not run.

## How it works

1. **`scan`** runs every check in one call:

   | Check | Finds |
   |---|---|
   | [Agent Threat Rules](https://github.com/Agent-Threat-Rule/agent-threat-rules) | prompt injection, tool poisoning, exfiltration, credential theft, agent manipulation |
   | Python data-flow analysis | untrusted input reaching `eval`, a shell, SQL, LDAP or a request URL; unsafe deserialisation |
   | [Trivy](https://github.com/aquasecurity/trivy) | dependencies with known CVEs, credentials stored in plain text |
   | File permissions | credential files other accounts can read |

2. **Your AI reviews.** A document *about* an attack matches the same pattern as the attack itself, so pattern matches are leads: they do not count toward the score until reviewed. For something not yet installed, it also reads the files an assistant would obey (skills, hooks, manifests, install scripts).
3. **`review`** records the decisions and gives the verdict. A dismissal needs a reason and is printed in the report. Decisions, and problems found by reading, are remembered while the file stays byte-for-byte the same. Something not yet installed is not SAFE until its key files have been read.

| Verdict | Score | Meaning |
|---|---|---|
| ✅ SAFE | 0 | nothing found that needs action |
| ⏳ INCOMPLETE | 0 | nothing found, but a check could not run |
| 🔍 NEEDS REVIEW | 0–15 | leads or key files nobody has looked at |
| 🔵 CAUTION | 1–15 | look at the findings first |
| ⚠️ HIGH RISK | 16–50 | fix or remove the flagged items |
| 🚫 AVOID | 51–100 | do not install, or uninstall |

A finding adds 25 (critical), 10 (high), 3 (medium) or 1 (low). Known CVEs add at most 50 together: an old dependency is a reason to upgrade, not proof of malice. A confirmed critical finding is always AVOID.

Reports go to `~/.tomofound/reports/<scan>/` as `report.md`, `report.json` and `report.sarif` (SARIF 2.1.0, for GitHub code scanning and similar).

### Speed

Same 750 real files (5.8 MB of vendor skills and plugins), same upstream rules release, 4 cores:

| | Old engine, run to the end | Now |
|---|---|---|
| First scan | 467 s, rules only | 2.5 s, every check |
| Scanning again | – | 0.4 s |
| Matches on these harmless files | 946 | 128, shown as 87 because identical files are merged |

In practice v0.5 stopped after 30 seconds, so on a tree this size it never saw most files. About 50× comes from the matcher and 4× from using all cores. Each of the 2,408 patterns now comes with the literal text a match must contain, and only patterns whose text is present are run. Results are the same as running all of them; the build and the tests compare the two.

### What is left out

Of the 844 upstream rules, 196 are not used, because they cannot help here:

| Rules | Why |
|---|---|
| 182 | look at things that exist only while an agent runs |
| 8 | do not match upstream's own example of what they should catch |
| 4 | retired upstream, or depend on a condition a file cannot meet |
| 2 | consist of one pattern that matches ordinary documentation |

Another 12 such patterns were taken out of 5 rules that stay: the words "bash" and "delete", "Claude can", and so on. They matched up to 378 of 605 harmless files. The price, measured in December 2026: of upstream's 39 attack samples for these 7 rules, 30 are still caught. Each pattern is listed with its measurement in `scripts/build_atr_rules.py`.

### Limits

- Regexes and AI reviewers both miss things. SAFE means nothing was found, not that nothing is there.
- `node_modules` and virtual environments are not read, only checked for known CVEs through a lock file. When a repository or archive ships them, the verdict is at best INCOMPLETE.
- Compiled programs and nested archives cannot be checked; they are listed as a gap. Images, fonts, audio, video and PDF are not looked at, nor are `.csv`, `.xsd` and `.css`.
- Secrets in documentation, tests and examples are often samples, so they are leads to review, not findings.
- Without a lock file or pinned versions, dependencies cannot be matched to CVEs.
- Files over 8 MB are listed in the report as not checked.

### Privacy

Scans run on your computer. The AI you use sees file contents only through `read_file`, which opens files from the scan it is given or an extension directory and withholds the values in credential files (`.env`, `auth.json`, `oauth_creds.json`, `credentials.json`, `.credentials.json`, `.npmrc` and similar). `~/.ssh`, `~/.aws` and similar directories are never opened. Of `~/.claude.json` and Claude Desktop's configuration only the MCP server entries are used, without their environment and header values. Trivy, on your computer, also checks these files for stored secrets; the report then gives the kind and line, not the text around it.

## Troubleshooting

| Problem | Do this |
|---|---|
| The tools do not appear | `python3 --version` must say 3.9 or newer. Quit Claude Desktop completely (Cmd-Q) and reopen it. |
| "Trivy is still downloading" | Scan again in a minute; an interrupted download resumes. To see progress: `python3 ~/.tomofound/server/trivy_server.py install-trivy` |
| "SHA-256 MISMATCH" | Something between you and GitHub changes downloads, often a company proxy. tomofound will not run an unverified binary. Install Trivy another way and put it on `PATH`. |
| A file "was stopped after 20s" | Its content makes pattern matching extremely slow. That can be deliberate; look at the file. |

## Contributing

`python -m pytest tests/` needs only `pytest`. `CLAUDE.md` holds the rules for dependencies and releases.

- **Report a false positive** with the rule ID. A pattern that matches harmless files goes into `NOISY_PATTERNS` in `scripts/build_atr_rules.py`, with the measurement.
- **Trivy and the rules update by pull request.** Every Wednesday a workflow looks for new releases. It takes one that has not changed for 7 days, checks the licence, rebuilds the rules, counts every new pattern on about 700 harmless files, runs the tests, tries the new Trivy, and opens a pull request with the results. Look at the patterns marked ⚠️, then merge, or close it to skip those versions. To run it at once: **Actions → Update dependencies → Run workflow**, or `python scripts/update_deps.py` on your computer. The run fails, and GitHub tells you, when a release needs a person, for example because its licence changed. In a fork, first allow it to open pull requests under *Settings → Actions → General*. GitHub pauses the schedule after 60 days without activity in the repository.
- **Release**: `python scripts/release.py X.Y.Z`, merge, then publish a GitHub release `vX.Y.Z` on the merge commit. A workflow checks the versions and attaches `tomofound.mcpb`.

## Supply chain

tomofound runs with elevated trust, so every external component and connection is listed here. A change that touches this list must update it in the same PR.

### Runtime dependencies

| Component | Version | License | Notes |
|---|---|---|---|
| Python 3 | ≥ 3.9, yours | [PSF-2.0](https://docs.python.org/3/license.html) | Standard library only. No packages from PyPI. |
| Trivy | `0.77.0`, pinned as `_TRIVY_PIN` in `server/trivy_tool.py` | [Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE) | Downloaded to `~/.tomofound/tools/` when there is none on `PATH`, and checked against the SHA-256 upstream publishes. The hash of the unpacked binary is recorded in `trivy.json` beside it and checked before every use; a copy that was altered or is off the pin is replaced. Pinned because Trivy itself shipped a malicious release with matching checksums in March 2026; for the same reason a new release is only taken after 7 days and a review. Its CVE *database* updates by itself. |
| Agent Threat Rules | `v4.3.1`, pinned as `ATR_PIN` in `scripts/build_atr_rules.py` | [MIT](https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/v4.3.1/LICENSE) | **Shipped with tomofound**: 648 of its 844 rules, converted to `server/atr_rules.json`. The licence was read at that tag (SPDX `MIT`, sha256 `aaf963e7…c92598`) and covers `rules/`, which holds no licence file of its own. The text is kept in `server/atr_rules.LICENSE`. The build stops if either changes. |
| `git` | any, yours | [GPL-2.0](https://git-scm.com/about/free-and-open-source) | Only to clone a GitHub URL. Run as a separate program. |

For maintainers only, never on a user's machine: `PyYAML >=6,<7` ([MIT](https://github.com/yaml/pyyaml/blob/main/LICENSE)) reads the upstream rules during a build, and `pytest` ([MIT](https://github.com/pytest-dev/pytest/blob/main/LICENSE)) runs the tests.

### Outbound network calls

| Address | Why | When |
|---|---|---|
| `github.com/aquasecurity/trivy/releases/download/v0.77.0/…`, redirecting to `release-assets.githubusercontent.com` | Trivy and its checksums | Server start or a scan, when there is no usable Trivy |
| `mirror.gcr.io`, `ghcr.io` | Trivy's CVE database | By Trivy, during a scan that includes dependencies |
| `github.com/<owner>/<repo>` | `git clone --depth 1` | You asked to scan that repository |
| `https://<host>/….zip` (or `.mcpb`, `.skill`, `.dxt`, `.plugin`) | The archive | You asked to scan that URL. https only; private, loopback and cloud-metadata addresses are refused, also after a redirect. |
| `github.com/rotoyang/tomofound/archive/<tag>.tar.gz`, redirecting to `codeload.github.com` | tomofound itself, at a release tag | `setup.sh` |
| `github.com/rotoyang/tomofound` at the release tag | tomofound itself | By Claude Code or Codex, when you install or update the plugin |
| `github.com/Agent-Threat-Rule/agent-threat-rules/archive/refs/tags/v4.3.1.tar.gz` | The rules | Maintainers and CI, building `atr_rules.json`. Never on a user's machine. |
| `api.github.com/repos/…/releases` and `raw.githubusercontent.com/…/LICENSE` of Trivy and the rules; `git clone` of `github.com/anthropics/claude-plugins-official` ([Apache-2.0](https://github.com/anthropics/claude-plugins-official/blob/c9308d8f85c0dd11919e9c9620743e5246980241/LICENSE)) and `github.com/cloudflare/skills` ([Apache-2.0](https://github.com/cloudflare/skills/blob/632f781b4a1f889050af7dbf70e83375135ba1ad/LICENSE)) | New releases, their licence, and harmless files to count matches on (only read, never shipped) | Maintainers and CI, in `scripts/update_deps.py`. Never on a user's machine. |

Nothing is ever sent about you, your files or your results. There is no tomofound server: scans use your computer and your own AI subscription. Trivy's usage reporting and version check (`check.trivy.dev`) are switched off. `network.hosts` in `.claude-plugin/plugin.json` repeats the hosts for Claude Code, as information; Claude Code does not enforce the list.

### Files written

- `~/.cache/trivy` (macOS: `~/Library/Caches/trivy`), by Trivy: its CVE database, about 1.9 GB unpacked, fetched the first time a scan includes dependencies.
- `~/.tomofound/`: the server (`setup.sh` only), Trivy, reports, `cache.json` (results by content hash), `decisions.json` (what reviews decided and found), and repositories being scanned, deleted after the review or after a day.
- By `setup.sh`, for the clients it finds: the `tomofound` entry in `claude_desktop_config.json`, `~/.codex/config.toml` and `~/.gemini/settings.json`, and the skill in `~/.codex/skills/security-scan/` and `~/.gemini/skills/security-scan/`. A configuration it cannot parse is left alone.

### Repository assets

| Asset | What it is |
|---|---|
| `server/trivy_server.py` | Entry point: the three tools, the prompt, the command line |
| `server/mcp_stdio.py` | The MCP protocol over stdio: 2026-07-28, and 2025-11-25 back to 2024-11-05 |
| `server/scanner.py`, `server/scan_worker.py` | Runs a scan and the review; pattern checks in killable child processes |
| `server/atr_catalog.py`, `server/atr_rules.json`, `server/atr_rules.LICENSE` | Rule matcher, the converted rules and their licence |
| `server/python_analyzer.py` | Python data-flow analysis |
| `server/trivy_tool.py` | Installs, verifies and runs Trivy |
| `server/intake.py` | Path safety, discovery, clone, unpack, read |
| `server/report.py` | Score, verdict and report files |
| `skills/security-scan/SKILL.md` | The instructions, the same file for every client |
| `.claude-plugin/`, `.mcp.json` | Claude Code plugin and marketplace, pinned to a release tag |
| `.codex-plugin/` | Codex plugin |
| `setup.sh` | Installer |

### Attribution

- **Agent Threat Rules** © [ATR Contributors](https://github.com/Agent-Threat-Rule/agent-threat-rules), MIT. Redistributed in converted form with its licence. Each finding names and links the rule that produced it.
- **Trivy** © [Aqua Security](https://github.com/aquasecurity/trivy), Apache-2.0. Downloaded from upstream, not redistributed.

## License

[MIT](LICENSE)
