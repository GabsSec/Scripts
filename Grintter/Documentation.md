# Grintter

> *"Zero packets. Maximum visibility. Only the grin remains in scope."*

Passive-only subdomain reconnaissance with strict scope enforcement for bug bounty.

Grintter aggregates subdomains from third-party OSINT sources and Certificate Transparency logs, expands them with **offline** permutations, and filters the resulting dataset against the program's scope rules — without sending a single request to the target's infrastructure.

It targets the actual bottleneck at the start of a program: turning a six-figure candidate pile into a list of assets you are authorized to touch, without burning traffic or tripping WAFs and access logs.

- **Author:** GabsSec ([NotCheshire](https://github.com/<owner>))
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
