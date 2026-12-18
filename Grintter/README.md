# Grintter

> *"Zero packets. Maximum visibility. Only the grin remains in scope."*

Passive-only subdomain reconnaissance with strict scope enforcement for bug bounty.

Grintter aggregates subdomains from third-party OSINT sources and Certificate Transparency logs, expands them with **offline** permutations, and filters the resulting dataset against the program's scope rules — without sending a single request to the target's infrastructure.

It targets the actual bottleneck at the start of a program: turning a six-figure candidate pile into a list of assets you are authorized to touch, without burning traffic or tripping WAFs and access logs.

- **Author:** NotCheshire ([NotCheshire](https://github.com/<owner>))
- **Status:** v1.1.0 — passive collection plus local filtering. Nothing beyond that.
- **Python:** 3.10+

---

## Table of contents

- [How it works](#how-it-works)
- [What Grintter does not do](#what-grintter-does-not-do)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Scope rules](#scope-rules)
- [Output](#output)
- [Exit codes](#exit-codes)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)
- [Legal](#legal)
- [License](#license)

---

## How it works

Six ordered stages, one artifact each:

| # | Stage | Tool / source | Traffic |
| :- | :--- | :--- | :--- |
| 1 | Subdomain enumeration | `subfinder -all` | Passive (third-party APIs) |
| 2 | Subdomain enumeration | `amass enum -passive` | Passive |
| 3 | CT logs | native `crt.sh` query via `urllib`, 2 attempts | Passive |
| 4 | Historical URLs → hosts | `gau --subs` | Passive (Wayback, CommonCrawl, OTX) |
| 5 | Permutations | `alterx` (reads the consolidated list on stdin) | Offline, zero network |
| 6 | Consolidation + scope filter | `re` + `urlparse` | Local |

No stage resolves DNS, probes HTTP, or opens a socket to the target. All traffic goes to public third-party APIs.

Consolidation (stage 6) keeps hosts that are the root domain or end in `.root-domain`. Sibling domains outside that tree are discarded.

Stage failures are recorded and reported at the end but do not abort the run, except for a missing dependency or an unreadable scope file.

## What Grintter does not do

Stating this up front prevents wrong expectations:

- **No DNS resolution.** Nothing in the final list has been validated as live.
- **No HTTP probing, screenshots, or port scanning.**
- **No confirmation that a permutation exists.** `alterx` generates plausible hypotheses; they reach the scope filter like any other candidate.
- **No traversal outside the root domain** you supplied.

The output is a **list of authorized candidates**, ready to feed an active stage (`dnsx`, `httpx`) afterwards.

## Requirements

- **Python 3.10+** (the code uses `list[str]` and `Path | None`).
- **Go 1.21+** with `~/go/bin` populated. The script appends `~/go/bin` to the process `PATH`, but the tools must be compiled first.
- Network access to the third-party APIs.
- **OWASP Amass v4** — mandatory. v5 has known regressions around `-passive` and empty output and breaks stage 2. Grintter warns when it detects v5.

API keys are optional. `subfinder` and `amass` read provider configs (`~/.config/subfinder/provider-config.yaml`) and return more results with them.

## Installation

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest

# Amass: pin v4.2.0. Do NOT use @main / @master (that is v5).
go install -v github.com/owasp-amass/amass/v4/...@v4.2.0
```

Confirm all four binaries resolve, or just let Grintter do it:

```bash
for t in subfinder amass gau alterx; do command -v "$t" || echo "MISSING: $t"; done
```

```bash
git clone https://github.com/<owner>/grintter.git
cd grintter
chmod +x grintter.py
python3 grintter.py --check
```

If `~/go/bin` is not in your shell `PATH`:

```bash
export PATH="$PATH:$HOME/go/bin"
```

## Usage

### Interactive

```bash
python3 grintter.py
```

```text
[?] Enter root target domain (e.g., example.com): example.com
[?] Path to IN-SCOPE file (e.g., scope.txt) [Leave empty for *.domain]:
[?] Path to OUT-OF-SCOPE file (optional, press Enter to skip):
```

1. **Root domain.** Accepts `https://example.com/path?x=1` and normalizes to `example.com`. IP addresses and malformed hostnames abort with exit code 1.
2. **In-scope file.** Path to a rules file. Empty input falls back to `example.com` **and** `*.example.com`. A missing file aborts with exit code 1.
3. **Out-of-scope file.** Optional. Always evaluated after in-scope: a host matching both lists is excluded.

### Non-interactive

```bash
python3 grintter.py -d example.com -s scope.txt -x oos.txt -y
```

`-y` suppresses prompts and uses defaults for omitted optional values. `-d` is always required, either as a flag or as a prompt answer.

### Flags

| Flag | Argument | Meaning |
| :--- | :--- | :--- |
| `-d`, `--domain` | domain | Root target domain |
| `-s`, `--scope` | path | In-scope rules file |
| `-x`, `--exclude` | path | Out-of-scope rules file |
| `-w`, `--workdir` | path | Output directory (default: `./<domain>`) |
| `--timeout` | seconds | Per-tool timeout (default: `1800`) |
| `--no-permutations` | — | Skip stage 5 (`alterx` not required) |
| `-y`, `--yes` | — | Non-interactive; defaults for omitted optional values |
| `--check` | — | Verify dependencies and exit |

## Scope rules

One rule per line, `#` starts a comment (whole-line or inline). Scheme, credentials, path and port are stripped automatically, so platform assets can be pasted as-is.

```text
# all of the below normalize to example.com
example.com
https://example.com/some/path?x=1
user@example.com:8443
```

The matcher, the wildcard traps, and why `*.domain` also covers the apex: **[docs/SCOPE_RULES.md](docs/SCOPE_RULES.md)**. Read it before trusting a program's scope to this filter.

## Output

```text
./example.com/
├── _logs/
│   ├── subfinder.err
│   ├── amass.err
│   ├── gau.err
│   └── alterx.err
├── subfinder.txt                  # raw, stage 1
├── amass.txt                      # raw, stage 2
├── crtsh.txt                      # raw, stage 3
├── gau.txt                        # raw, stage 4
├── 1_passive_base_subdomains.txt  # consolidated passive list, deduplicated
├── 2_offline_permutations.txt     # alterx output
├── 3_raw_massive_candidates.txt   # union of the two above, pre-filter
└── 4_FINAL_IN_SCOPE_TARGETS.txt   # final result: in scope
```

The numeric prefix is the pipeline read order. Only `4_` should be consumed downstream. Re-runs in the same directory overwrite raw files; `_logs/` holds one stderr log per tool.

Terminal summary:

```text
==============================================================
[✓] GRINTTER EXECUTION COMPLETE (100% Passive / Zero Traffic)
[✓] Total raw candidates generated : 184,302
[✓] Strictly IN-SCOPE targets      : 1,077
[✓] Clean target list saved to     : example.com/4_FINAL_IN_SCOPE_TARGETS.txt
==============================================================
```

An empty final list also prints a warning. A non-zero stage appears as `[!] Stage(s) failed: ...` with the log directory.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Run completed (stage failures are reported, not fatal) |
| `1` | Missing dependency, invalid domain, unreadable scope file, or zero valid in-scope rules |
| `130` | Interrupted with `Ctrl+C` |

## Known limitations

- Wildcards only work as a `*.` prefix. `dev-*.example.com` falls through to exact comparison and never matches.
- The filter is purely textual. There is no DNS validation, so non-existent permutations remain in the final list.
- Stage output is not sanity-checked for volume. A source returning junk inflates `3_raw_massive_candidates.txt`.
- Scope filtering is applied to the consolidated dataset, not to the sources: raw files may contain out-of-scope hosts (useful for auditing, not for downstream use).
- `crt.sh` is queried with a fixed 25-second timeout and no backoff beyond a single retry.
- No caching between runs, no controlled parallelism, no resume.
- `alterx` runs only when the consolidated list is non-empty.

## Troubleshooting

See **[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)** for failure modes and their fixes.

Quick hits:

- `Missing required dependencies` → binary not on `PATH`; check the install section.
- `amass.txt` empty → almost certainly v5 installed; reinstall pinned to `@v4.2.0`.
- `crtsh.txt` empty → rate limiting or 5xx from `crt.sh`; wait and re-run.
- Final list too short → an over-broad exclusion, or a missing apex rule.

## Roadmap

- [x] Passive multi-tool orchestration and native `crt.sh` integration
- [x] Offline permutation engine (`alterx`)
- [x] Strict in-scope / out-of-scope filtering
- [x] CLI flags, non-interactive mode, per-stage logging, timeouts
- [ ] Optional active modules (DNS resolution, endpoint discovery)
- [ ] Per-run machine-readable report (JSON)
- [ ] Scope wildcard matching mid-label and at the apex

# Scope rule semantics

This document describes the **exact** behavior of the Grintter filter. It is short on purpose: the matcher is four lines long and has three traps.

## Accepted format

One rule per line. Rules are normalized on read:

1. `strip()` and `lower()`.
2. Blank lines and lines starting with `#` are ignored; inline `#` comments are cut.
3. Scheme, credentials, path and port are removed: `urlparse(...).hostname` for URLs, `split("/")` → `split("@")[-1]` → `split(":")[0]` otherwise.
4. Trailing dots are stripped. `**.` is normalized to `*.`.

```text
# every line below becomes the rule "example.com"
example.com
Example.COM
https://example.com
https://example.com:8443/api/v1?x=1
user@example.com:8443
```

Lines that fail domain validation after normalization are dropped silently.

## Matching

```python
for rule in rules:
    if rule.startswith("*."):
        base = rule[2:]
        if candidate == base or candidate.endswith(f".{base}"):
            return True
    elif candidate == rule:
        return True
return False
```

| Rule | Matches | **Does not match** |
| :--- | :--- | :--- |
| `example.com` | `example.com` | `a.example.com` |
| `*.example.com` | `example.com`, `a.example.com`, `a.b.example.com` | `notexample.com` |

Candidates are compared lowercased, without scheme, path or port.

## Trap 1 — wildcards cover the apex

`*.example.com` includes `example.com` itself. This is deliberate: a wildcard in a scope file always means "this host and everything beneath it", which is how programs write exclusions.

```text
# excludes staging.example.com and everything under it
staging.example.com
*.staging.example.com
```

The second line alone is already sufficient, but listing both keeps the file readable and survives a future change to the matching rules.

## Trap 2 — wildcards only work as a prefix

Only the leading `*.` is interpreted. Rules like `dev-*.example.com` or `api.*.example.com` do not start with `*.`, fall through to exact comparison, and never match anything.

```text
# never matches
dev-*.example.com

# does match
*.example.com
```

## Trap 3 — out-of-scope always wins

```python
if matches_rule(candidate, in_scope_rules):
    if not matches_rule(candidate, out_of_scope_rules):
        valid_targets.add(candidate)
```

An explicit in-scope rule for `api.example.com` is overridden if the out-of-scope list matches the same host. You cannot punch a hole in an exclusion by adding the host to the in-scope file.

## What this filter is not

- Not scope validation for the program. It does not parse platform syntax (HackerOne, Bugcrowd, Intigriti), has no concept of third-party assets, and knows nothing about test-type restrictions.
- Not proof that a host exists or responds.
- It is a textual safety net over candidates. The program's scope page remains the source of truth.

## Checklist before trusting a list

- [ ] The in-scope file lists both the apex and the wildcard where intended.
- [ ] No rule uses a wildcard mid-label.
- [ ] Every exclusion covers the host and its subtree.
- [ ] A sample of `4_FINAL_IN_SCOPE_TARGETS.txt` was reviewed against the program page.
- [ ] Raw files (`subfinder.txt`, `gau.txt`, …) were not used downstream without passing the filter.

# Architecture and file contract

Reference for stage contracts, error behavior, and design limits.

## Pipeline

| # | Function | Input | Output | Failure handling |
| :- | :--- | :--- | :--- | :--- |
| 1 | `run_tool(["subfinder", ...])` | root domain | `subfinder.txt` | recorded in `failures` |
| 2 | `run_tool(["amass", "enum", "-passive", ...])` | root domain | `amass.txt` | recorded in `failures` |
| 3 | `fetch_crtsh()` | root domain | `crtsh.txt` | 2 attempts, then recorded |
| 4 | `run_tool(["gau", "--subs", ...])` | root domain | `gau.txt` | recorded in `failures` |
| 5 | `run_tool(["alterx", "-silent"])` | `1_` on stdin | `2_offline_permutations.txt` | recorded in `failures` |
| 6 | `consolidate_passive_sources()` | `1..4` raw | `1_passive_base_subdomains.txt` | regex extraction, skips missing files |
| 7 | `generate_and_enforce_scope()` | `1_` + `2_` | `3_`, `4_` | scope filter, no fallback |

`failures` is printed once at the end. A failed stage never aborts the run.

## Invariants

- **No shell.** `subprocess.run` receives an argument list, `shell=False`.
- **No string interpolation into commands.** The domain is validated by `sanitize_domain()` before reaching argv, and the scope filter runs afterwards regardless.
- **Explicit paths.** Every stage receives its output path; nothing relies on CWD.
- **Output to disk, not memory.** Only the consolidated set is held in memory, deduplicated, before being written.
- **Stderr is preserved.** One log per tool in `_logs/`; the last 8 lines are echoed on failure.

## Exit paths

| Condition | Behavior |
| :--- | :--- |
| Dependency missing | `sys.exit(1)` before any network call |
| Invalid domain / IP | `sys.exit(1)` in `sanitize_domain()` |
| Missing scope file | `sys.exit(1)` in `load_scope_rules()` |
| Zero valid in-scope rules | `sys.exit(1)` before stage 1 |
| Tool timeout | stage marked failed, pipeline continues |
| Tool non-zero exit | stage marked failed, stderr tail echoed |
| `crt.sh` failure | after 2 attempts, empty file, stage marked failed |
| `Ctrl+C` | exit 130 |
| Empty final list | warning, exit 0 |

## Timeouts

`--timeout` defaults to 1800 s and applies to every subprocess stage. `crt.sh` uses a fixed 25 s HTTP timeout because the endpoint degrades long before that.

## Amass version gate

`amass_major_version()` parses `amass -version` and warns at v5 or above. v5 regressions around `-passive` and `-o` produce empty output rather than errors, so the warning is the only signal available. The script does not pin or install versions.

## Scope engine

`normalize_rule()` and `matches_rule()` are the security-relevant surface. Semantics and traps are specified in [SCOPE_RULES.md](SCOPE_RULES.md). Any change there must update that document.

## Deliberate omissions

- No `asyncio`: the stages are sequential and the tools already parallelize internally.
- No config file: flags and two text files cover the surface.
- No database or cache: each run is independent.
- No `shell=True` convenience wrappers.

# Troubleshooting

## `Missing required dependencies: ...`

A binary is not on `PATH`. Run the check from the README, then export `~/go/bin`:

```bash
export PATH="$PATH:$HOME/go/bin"
```

If the tool is genuinely absent, install it. `alterx` can be dropped entirely with `--no-permutations`.

## `amass.txt` is empty

Almost always OWASP Amass v5. Its regressions with `-passive` and output handling make the stage return nothing while exiting successfully.

```bash
amass -version
go install -v github.com/owasp-amass/amass/v4/...@v4.2.0
```

Grintter prints a warning at startup when it detects v5. If you see the warning, this is the cause.

## `crtsh.txt` is empty

`crt.sh` rate-limits and returns 5xx/504 frequently. Two attempts are made, then the stage is logged as failed and the pipeline continues. Wait a few minutes and re-run; the rest of the dataset is unaffected.

## `[!] Invalid domain format` / `is an IP address`

The root input must be a multi-label domain. `localhost`, `intranet`, and bare IPs are rejected because every source here is DNS-oriented.

```text
good: example.com, https://example.com/path, sub.example.com
bad : 10.0.0.1, localhost, example
```

## `[!] Scope file not found`

The in-scope path is wrong. With no file, the default is `<domain>` plus `*.<domain>`. Note that a missing out-of-scope file is also fatal — a typo there silently disables all exclusions otherwise.

## `[!] No valid in-scope rules loaded`

The file exists but every line was a comment, blank, or invalid. Check the format in [SCOPE_RULES.md](SCOPE_RULES.md).

## Final list is much shorter than expected

Check, in order:

1. The out-of-scope file is not over-broad. A single `*.example.com` exclusion erases everything.
2. The in-scope file covers the hosts you want — wildcards need the `*.` prefix, and the apex is only included via the wildcard, not implicitly.
3. The domain actually has subdomains in the raw files: `wc -l subfinder.txt amass.txt crtsh.txt gau.txt`.
4. Nothing failed: the summary prints `Stage(s) failed` when a source was lost.

## Final list is full of hosts that do not resolve

Expected. There is no DNS validation; permutations are hypotheses. Pass `4_FINAL_IN_SCOPE_TARGETS.txt` through `dnsx` or `httpx` for confirmation.

## `timed out after Ns`

`amass` and `gau` are the usual culprits on large targets. Raise `--timeout` or split the target.

## Interrupted run, stale files

Re-run into the same directory: raw files are overwritten and `_logs/` is appended per tool. Nothing is merged from the previous run except the files themselves, which the pipeline re-reads. Delete the directory if you want a clean slate.

# Changelog

All notable changes to this project. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows [SemVer](https://semver.org/).

## [1.1.0]

### Fixed

- `matches_rule` — `*.domain` now matches the apex (`domain` itself). Previously an exclusion like `*.staging.example.com` left `staging.example.com` in scope.
- `crt.sh` wildcard stripping used `lstrip("*.")` (character-set strip); now removes only the leading `*.` and dot.
- Empty consolidated list wrote `"\n"` and passed the `st_size > 0` check, running `alterx` on a blank file. Now writes an empty string and checks item count.
- `load_scope_rules` returned `[]` for a missing file, silently disabling exclusions. Missing out-of-scope files are now fatal.
- `subfinder` and `amass` wrote via `-o` while `gau` used stdout redirection; all stages now redirect stdout to their raw file consistently.
- `run_tool` ignored return codes and discarded stderr. Non-zero exits are now detected, logged to `_logs/<tool>.err`, and echoed.
- No subprocess timeout; a hung tool blocked the pipeline. Added `--timeout` (default 1800 s).
- `mkdir` without `parents=True`; `sanitize_domain` accepted `a..b`, edge hyphens, and credentials. Now validated per label, with an explicit IP rejection.
- `PATH` built with a hardcoded `:`; now uses `os.pathsep`.
- Console could crash on box/check glyphs under cp1252; stdio is reconfigured to UTF-8.

### Added

- `argparse` interface: `-d/--domain`, `-s/--scope`, `-x/--exclude`, `-w/--workdir`, `--timeout`, `--no-permutations`, `-y/--yes`, `--check`. Interactive flow is preserved when no flags are given.
- Amass v5 detection with an advisory warning.
- `crt.sh` retry and host validation on returned names.
- Per-stage failure accounting in the final summary.
- `SIGINT` handling, exit code 130.
- Rule normalization: inline comments, `**.` → `*.`, deduplication.

### Changed

- Workspace directory is configurable; default remains `./<domain>`.
- `stderr` is no longer discarded.

## [1.0.0]

Initial release: passive multi-tool orchestration, offline permutations, strict scope filtering.

## Legal

Intended for educational use and authorized security assessments under bug bounty programs. v1.1.0 performs only passive OSINT collection and local processing. The author (GabsSec) accepts no liability for misuse. Confirm the program's rules and obtain explicit authorization before testing any target — and remember that "passive" does not mean "in scope": a subdomain collected from a third party can still be excluded by the program.

## License

MIT. See [LICENSE](LICENSE).

MIT License

Copyright (c) 2026 GabsSec (NotCheshire)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
