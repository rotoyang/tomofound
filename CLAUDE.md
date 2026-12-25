# Project conventions

## Supply-chain documentation must stay in sync

tomofound is a security tool whose users run it with elevated trust. Its own external dependencies and outbound network surface are documented in the **Supply chain** section of `README.md`. **Whenever a change introduces, removes, or updates any of the following, the README tables MUST be updated in the same PR:**

- `_TRIVY_PIN` in `server/trivy_tool.py` or `ATR_PIN` in `scripts/build_atr_rules.py`.
- A new external binary fetched at install or first-run time (currently only Trivy).
- A new outbound URL pattern called from server code (`urllib.request.urlopen`, `subprocess.run(["git", ...])`, the `_SSRF_SAFE_OPENER`, etc.). Also update `network.hosts` in `.claude-plugin/plugin.json`.
- A new file the installer or server writes outside `~/.tomofound/`.
- A new bundled repo asset that ships to user machines (`server/`, `skills/`, `setup.sh`, the plugin directories). `setup.sh` copies `server/` and `skills/` whole, so there is no file list to maintain; `scripts/build_mcpb.py` has one (`CONTENTS`), checked by `tests/test_plugin_packaging.py`.

**The server runs on the Python standard library alone, from Python 3.9.** That is what makes the install one step and removes ~25 unpinned transitive packages. Do not add a `pip install`; if a dependency looks unavoidable, that is a decision for the maintainer, not part of another change.

`scripts/update_deps.py` does all of this for a new Trivy or ATR release: pins, README, CHANGELOG, licence check and the hit rate of new patterns. `.github/workflows/update-deps.yml` runs it weekly and opens a pull request. Use it instead of editing pins by hand. Merging stays with a person, and the 7-day wait (`MIN_AGE_DAYS`) stays: a compromised release is usually found by others within days. When README wording around a pin or a rule count changes, update the patterns in `readme_counts` (a test compares them).

If you can't update the README tables in the same change (for example because the new dependency isn't decided yet), open the PR as a draft and list the missing entries in the PR description.

## License verification is mandatory before integrating any new dependency

Before opening a PR that adds a new runtime dependency, external binary, fetched data source, or threat-intel catalog, the contributor MUST:

1. Locate the upstream LICENSE file at the exact commit / tag / version being pinned. Record the SPDX identifier and the URL to the LICENSE file.
2. Confirm the license actually covers the artifact we are consuming — some projects split engine code and rule data under different licenses; the license that matters is the one on what we read.
3. Confirm our usage model is compatible. A snapshot in the repo is redistribution and requires a permissive license + LICENSE retention. The ATR rules are shipped this way: MIT, converted to `server/atr_rules.json`, licence kept in `server/atr_rules.LICENSE`. `scripts/build_atr_rules.py` refuses to build when the upstream LICENSE differs from the reviewed one; read the new text before changing `LICENSE_SHA256`.
4. Record the result in the README **Supply chain > Runtime dependencies** table (with a License column linking to the upstream LICENSE) AND in the README **Supply chain > Attribution** section.
5. Reject GPL / AGPL / "no LICENSE file" / share-alike data licenses for v1 unless you can document why an exception is required and how it doesn't expose tomofound's own license (MIT) to virality.

`docs/catalog-architecture.md` contains the full protocol (local design notes, gitignored). The Supply chain table in `README.md` is the user-facing artifact that must be kept current.

## Checks must earn their place

A check that fires on ordinary files trains users to ignore the report. Before adding a rule or analysis, run it on real, harmless extensions and record the hit rate; drop ATR patterns that match documentation through `NOISY_PATTERNS` with the measurement. Pattern matches are leads for review and must not raise the score by themselves (`report.counts_now`).

The matcher must return exactly what running every regex would. Changes to `required()`, `starts()` or `Catalog` need the soundness test in `tests/test_atr_catalog.py` and a rebuild, which compares both on all upstream samples.

## Tests track behaviour, not paths

Tests live under `tests/` and need only `pytest`. New MCP tools, checks or analyzer rules need matching coverage in the same PR; refactors that don't change behaviour shouldn't need new tests but must keep the full suite passing (`python -m pytest tests/`). `tests/conftest.py` gives every test its own HOME and no network.

## Releases pin the installer, and the order matters

`setup.sh`, the Claude Code marketplace entry and the Codex plugin (through the same marketplace) all serve a release tag, never `main`. tomofound pins everything it depends on, and serving its own source off a moving branch while making that argument about everyone else's does not hold up. A commit merged to `main` must not reach users until a release says so.

The version is written in four places, which `tests/test_plugin_packaging.py` keeps equal. `scripts/release.py` sets them all:

| File | Field | Form |
|---|---|---|
| `setup.sh` | `TOMOFOUND_REF` default | `v0.6.0` |
| `.claude-plugin/plugin.json` | `version` | `0.6.0` (no `v`) |
| `.claude-plugin/marketplace.json` | `plugins[0].source.ref` | `v0.6.0` |
| `.codex-plugin/plugin.json` | `version` | `0.6.0` (no `v`) |

Cutting a release, in this order:

1. `python scripts/release.py X.Y.Z` and date the CHANGELOG section, in the release PR.
2. Merge it.
3. Publish a GitHub release `vX.Y.Z` on **that** commit. `.github/workflows/release.yml` checks that the tag matches the versions and attaches `tomofound.mcpb`.

Reversing 2 and 3 leaves `main` pointing at a tag that does not exist yet, and every documented install fails in that window. The failure is loud; it does not fall back to `main`, because that would reintroduce exactly the exposure the pin removes.

After publishing, confirm that a real install works:

```bash
curl -fsSL -o /dev/null -w "%{http_code}\n" https://github.com/rotoyang/tomofound/archive/vX.Y.Z.tar.gz
claude plugin install tomofound --marketplace rotoyang/tomofound
```
