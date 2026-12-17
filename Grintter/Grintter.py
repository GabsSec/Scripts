#!/usr/bin/env python3
"""
GRINTTER - 100% Passive Reconnaissance & Strict Scope Enforcer
Author: GabsSec (NotCheshire)

Orchestrates strictly passive OSINT tools + offline permutations, then enforces
Bug Bounty scope rules to produce clean targets.

Output is a list of in-scope *candidates*: no DNS resolution, no HTTP probing,
no packets sent to the target. Feed the final list into an active stage
downstream (dnsx, httpx, etc.).
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
from urllib.parse import quote, urlparse
import urllib.request

DEFAULT_TIMEOUT = 1800
CRTSH_ATTEMPTS = 2
MAX_STDERR_TAIL = 8

# Matches a syntactically valid, multi-label domain name.
DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

# Ensures ~/go/bin is in the Python process PATH
GO_BIN = str(Path.home() / "go" / "bin")
if GO_BIN not in os.environ.get("PATH", "").split(os.pathsep):
  os.environ["PATH"] = os.pathsep.join(
      filter(None, [os.environ.get("PATH", ""), GO_BIN])
  )


def configure_stdio() -> None:
  """Forces UTF-8 on the console streams so box/check glyphs never crash."""
  for stream in (sys.stdout, sys.stderr):
    try:
      stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError, ValueError):
      pass


def print_banner() -> None:
  banner = r"""
    ╔═══════════════════════════════════════════════════════════╗
    ║    |\__/,|   (`\   [ GRINTTER // Passive Recon & Scope ]  ║
    ║  _.|o o  |_   ) )  GabsSec // Whitehat & Purple Team      ║
    ║ -(((---(((-------- "Only the grin remains in scope."      ║
    ╚═══════════════════════════════════════════════════════════╝
    """
  print(banner)


def check_dependencies(tools: list[str]) -> None:
  """Verifies if all required passive CLI tools are installed."""
  missing = [tool for tool in tools if shutil.which(tool) is None]
  if missing:
    print(f"[!] Missing required dependencies: {', '.join(missing)}")
    print("[*] Install them via 'go install' and ensure ~/go/bin is in PATH:")
    print("    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
    print("    go install -v github.com/lc/gau/v2/cmd/gau@latest")
    print("    go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest")
    print("    go install -v github.com/owasp-amass/amass/v4/...@v4.2.0")
    sys.exit(1)


def amass_major_version() -> int | None:
  """Returns the installed Amass major version, or None if undetectable."""
  try:
    result = subprocess.run(
        ["amass", "-version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
  except (OSError, subprocess.SubprocessError):
    return None

  match = re.search(r"v?(\d+)\.\d+\.\d+", result.stdout + result.stderr)
  return int(match.group(1)) if match else None


def sanitize_domain(raw_input: str) -> str:
  """Strips protocols, credentials, ports, paths and validates the domain."""
  cleaned = raw_input.strip().lower()

  if "://" in cleaned:
    cleaned = urlparse(cleaned).hostname or ""
  else:
    cleaned = cleaned.split("/")[0].split("@")[-1].split(":")[0]

  cleaned = cleaned.rstrip(".")

  if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", cleaned):
    print(f"[!] '{cleaned}' is an IP address; supply a root domain instead.")
    sys.exit(1)

  if not DOMAIN_RE.match(cleaned):
    print(f"[!] Invalid domain format: '{cleaned}'")
    sys.exit(1)

  return cleaned


def normalize_rule(line: str) -> str | None:
  """Normalizes one scope line; returns None if it is blank/comment/invalid."""
  cleaned = line.strip().lower()
  if not cleaned or cleaned.startswith("#"):
    return None

  if "://" in cleaned:
    cleaned = urlparse(cleaned).hostname or ""
  else:
    cleaned = cleaned.split("#")[0].strip()
    cleaned = cleaned.split("/")[0].split("@")[-1].split(":")[0]

  cleaned = cleaned.strip().rstrip(".")

  if cleaned.startswith("**."):
    cleaned = cleaned[1:]

  if cleaned.startswith("*."):
    base = cleaned.lstrip("*.")
    return f"*.{base}" if DOMAIN_RE.match(base) else None

  return cleaned if DOMAIN_RE.match(cleaned) else None


def load_scope_rules(file_path: Path, required: bool) -> list[str]:
  """Reads, normalizes and deduplicates scope rules from a file."""
  if not file_path.exists():
    if required:
      print(f"[!] Scope file not found: {file_path}")
      sys.exit(1)
    print(f"[!] Skipping missing file: {file_path}")
    return []

  if file_path.is_dir():
    print(f"[!] Scope path is a directory, not a file: {file_path}")
    sys.exit(1)

  lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
  rules = [rule for rule in map(normalize_rule, lines) if rule]
  return list(dict.fromkeys(rules))


def matches_rule(candidate: str, rules: list[str]) -> bool:
  """Checks if a candidate is an exact rule or sits under a *. wildcard."""
  for rule in rules:
    if rule.startswith("*."):
      base = rule[2:]
      if candidate == base or candidate.endswith(f".{base}"):
        return True
    elif candidate == rule:
      return True
  return False


def fetch_crtsh(domain: str, output_file: Path, timeout: int) -> bool:
  """Queries crt.sh natively (Certificate Transparency logs), with retry."""
  print("[*] Querying crt.sh (Passive CT Logs)...")
  url = f"https://crt.sh/?q={quote(f'%.{domain}')}&output=json"
  request = urllib.request.Request(
      url, headers={"User-Agent": "Mozilla/5.0 (OSINT Research)"}
  )

  payload: list[dict] | None = None
  for attempt in range(1, CRTSH_ATTEMPTS + 1):
    try:
      with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
      break
    except Exception as exc:
      if attempt == CRTSH_ATTEMPTS:
        print(f"[!] crt.sh query failed or timed out: {exc}")
        output_file.write_text("", encoding="utf-8")
        return False
      print(f"[*] crt.sh attempt {attempt} failed, retrying...")

  subdomains: set[str] = set()
  for entry in payload or []:
    for candidate in str(entry.get("name_value", "")).splitlines():
      candidate = candidate.strip().lower()
      while candidate.startswith("*."):
        candidate = candidate[2:]
      candidate = candidate.lstrip(".").rstrip(".")
      if not DOMAIN_RE.match(candidate):
        continue
      if candidate == domain or candidate.endswith(f".{domain}"):
        subdomains.add(candidate)

  output_file.write_text(
      "\n".join(sorted(subdomains)), encoding="utf-8"
  )
  print(f"[+] crt.sh finished ({len(subdomains)} entries).")
  return True


def run_tool(
    command: list[str],
    output_file: Path | None = None,
    stdin_file: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    stderr_file: Path | None = None,
) -> bool:
  """Runs a subprocess without shell=True; returns True only on exit code 0."""
  tool_name = command[0]
  print(f"[*] Running {tool_name}...")

  try:
    with ExitStack() as stack:
      stdin_handle = (
          stack.enter_context(stdin_file.open("r", encoding="utf-8"))
          if stdin_file
          else subprocess.DEVNULL
      )
      stdout_handle = (
          stack.enter_context(output_file.open("w", encoding="utf-8"))
          if output_file
          else None
      )
      stderr_handle = (
          stack.enter_context(stderr_file.open("w", encoding="utf-8"))
          if stderr_file
          else subprocess.DEVNULL
      )

      result = subprocess.run(
          command,
          stdin=stdin_handle,
          stdout=stdout_handle,
          stderr=stderr_handle,
          timeout=timeout,
          check=False,
      )
  except subprocess.TimeoutExpired:
    print(f"[!] {tool_name} timed out after {timeout}s.")
    return False
  except FileNotFoundError:
    print(f"[!] {tool_name} not found in PATH.")
    return False
  except OSError as exc:
    print(f"[!] Error executing {tool_name}: {exc}")
    return False

  if result.returncode != 0:
    print(f"[!] {tool_name} exited with code {result.returncode}.")
    if stderr_file and stderr_file.exists():
      tail = stderr_file.read_text(
          encoding="utf-8", errors="ignore"
      ).strip().splitlines()[-MAX_STDERR_TAIL:]
      for line in tail:
        print(f"    {line}")
      print(f"    (full log: {stderr_file})")
    return False

  print(f"[+] {tool_name} finished.")
  return True


def consolidate_passive_sources(output_dir: Path, root_domain: str) -> Path:
  """Merges all passive OSINT outputs into a deduplicated base list."""
  unique_subdomains: set[str] = set()
  base_file = output_dir / "1_passive_base_subdomains.txt"

  domain_pattern = re.compile(
      rf"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.{re.escape(root_domain)}|{re.escape(root_domain)})"
  )
  source_files = ["subfinder.txt", "amass.txt", "crtsh.txt", "gau.txt"]

  for filename in source_files:
    txt_file = output_dir / filename
    if not txt_file.exists():
      continue

    content = txt_file.read_text(encoding="utf-8", errors="ignore").lower()
    for line in content.splitlines():
      line = line.strip()
      if not line:
        continue

      if "://" in line:
        host = (urlparse(line).hostname or "").rstrip(".")
        if host == root_domain or host.endswith(f".{root_domain}"):
          unique_subdomains.add(host)
      else:
        for match in domain_pattern.findall(line):
          unique_subdomains.add(match.rstrip("."))

  sorted_subs = sorted(unique_subdomains)
  base_file.write_text("\n".join(sorted_subs), encoding="utf-8")
  print(f"\n[+] Base passive subdomains collected: {len(sorted_subs)}")
  return base_file


def generate_and_enforce_scope(
    base_file: Path,
    perm_file: Path,
    output_dir: Path,
    in_scope_rules: list[str],
    out_of_scope_rules: list[str],
) -> None:
  """Merges passive + permutation datasets and filters strictly by scope."""
  all_candidates: set[str] = set()

  for file_path in [base_file, perm_file]:
    if file_path.exists():
      lines = file_path.read_text(
          encoding="utf-8", errors="ignore"
      ).splitlines()
      all_candidates.update(
          line.strip().lower() for line in lines if line.strip()
      )

  # Save raw massive dataset
  massive_file = output_dir / "3_raw_massive_candidates.txt"
  massive_file.write_text(
      "\n".join(sorted(all_candidates)), encoding="utf-8"
  )

  # Filter strictly by In-Scope and Out-of-Scope rules
  valid_targets: set[str] = set()
  for candidate in all_candidates:
    if matches_rule(candidate, in_scope_rules):
      if not matches_rule(candidate, out_of_scope_rules):
        valid_targets.add(candidate)

  final_in_scope_file = output_dir / "4_FINAL_IN_SCOPE_TARGETS.txt"
  sorted_valid = sorted(valid_targets)
  final_in_scope_file.write_text("\n".join(sorted_valid), encoding="utf-8")

  print("\n" + "=" * 62)
  print("[✓] GRINTTER EXECUTION COMPLETE (100% Passive / Zero Traffic)")
  print(f"[✓] Total raw candidates generated : {len(all_candidates):,}")
  print(f"[✓] Strictly IN-SCOPE targets      : {len(sorted_valid):,}")
  print(f"[✓] Clean target list saved to     : {final_in_scope_file}")
  print("=" * 62)

  if not sorted_valid:
    print("[!] Final list is empty. Check your in-scope/out-of-scope rules.")


def parse_args() -> argparse.Namespace:
  parser = argparse.ArgumentParser(
      prog="grintter",
      description=(
          "Passive subdomain reconnaissance with strict scope enforcement."
          " Sends zero packets to the target."
      ),
  )
  parser.add_argument("-d", "--domain", help="root target domain")
  parser.add_argument(
      "-s", "--scope", type=Path, help="in-scope rules file"
  )
  parser.add_argument(
      "-x", "--exclude", type=Path, help="out-of-scope rules file"
  )
  parser.add_argument(
      "-w", "--workdir", type=Path, help="output directory (default: ./<domain>)"
  )
  parser.add_argument(
      "--timeout",
      type=int,
      default=DEFAULT_TIMEOUT,
      help=f"per-tool timeout in seconds (default: {DEFAULT_TIMEOUT})",
  )
  parser.add_argument(
      "--no-permutations", action="store_true", help="skip alterx"
  )
  parser.add_argument(
      "-y",
      "--yes",
      action="store_true",
      help="non-interactive: use defaults for omitted optional values",
  )
  parser.add_argument(
      "--check", action="store_true", help="only verify dependencies and exit"
  )
  return parser.parse_args()


def resolve_scope_inputs(
    args: argparse.Namespace, domain: str
) -> tuple[list[str], list[str]]:
  """Resolves in-scope/out-of-scope rules from args or interactive prompts."""
  quiet = args.yes

  if args.scope:
    in_scope_rules = load_scope_rules(args.scope, required=True)
  elif quiet:
    in_scope_rules = [domain, f"*.{domain}"]
  else:
    scope_input = input(
        "[?] Path to IN-SCOPE file (e.g., scope.txt) [Leave empty for"
        " *.domain]: "
    ).strip()
    in_scope_rules = (
        load_scope_rules(Path(scope_input), required=True)
        if scope_input
        else [domain, f"*.{domain}"]
    )

  if args.exclude:
    out_of_scope_rules = load_scope_rules(args.exclude, required=True)
  elif quiet:
    out_of_scope_rules = []
  else:
    out_scope_input = input(
        "[?] Path to OUT-OF-SCOPE file (optional, press Enter to skip): "
    ).strip()
    out_of_scope_rules = (
        load_scope_rules(Path(out_scope_input), required=True)
        if out_scope_input
        else []
    )

  return in_scope_rules, out_of_scope_rules


def main() -> None:
  args = parse_args()
  configure_stdio()
  print_banner()

  required_tools = ["subfinder", "amass", "gau"]
  if not args.no_permutations:
    required_tools.append("alterx")
  check_dependencies(required_tools)

  if args.check:
    print("[+] All required dependencies are present.")
    return

  major = amass_major_version()
  if major is not None and major >= 5:
    print(
        "[!] Amass v5 detected. v5 has known regressions with -passive/-o;"
        " pin v4.2.0 if the amass stage returns nothing."
    )

  raw_target = args.domain or input(
      "[?] Enter root target domain (e.g., example.com): "
  )
  domain = sanitize_domain(raw_target)

  # Load scope rules before starting heavy tasks
  in_scope_rules, out_of_scope_rules = resolve_scope_inputs(args, domain)
  if not in_scope_rules:
    print("[!] No valid in-scope rules loaded; nothing can match.")
    sys.exit(1)

  output_dir = args.workdir or Path(domain)
  output_dir.mkdir(parents=True, exist_ok=True)
  logs_dir = output_dir / "_logs"
  logs_dir.mkdir(exist_ok=True)

  print(f"\n[*] Workspace created at: ./{output_dir}/")
  print(
      f"[*] Loaded {len(in_scope_rules)} in-scope rule(s) and"
      f" {len(out_of_scope_rules)} exclusion(s).\n"
  )

  failures: list[str] = []

  # 1. Subfinder
  if not run_tool(
      ["subfinder", "-d", domain, "-all", "-silent"],
      output_file=output_dir / "subfinder.txt",
      timeout=args.timeout,
      stderr_file=logs_dir / "subfinder.err",
  ):
    failures.append("subfinder")

  # 2. Amass (Passive)
  if not run_tool(
      ["amass", "enum", "-passive", "-d", domain, "-silent"],
      output_file=output_dir / "amass.txt",
      timeout=args.timeout,
      stderr_file=logs_dir / "amass.err",
  ):
    failures.append("amass")

  # 3. crt.sh
  if not fetch_crtsh(domain, output_dir / "crtsh.txt", timeout=25):
    failures.append("crtsh")

  # 4. GAU
  if not run_tool(
      ["gau", "--subs", domain],
      output_file=output_dir / "gau.txt",
      timeout=args.timeout,
      stderr_file=logs_dir / "gau.err",
  ):
    failures.append("gau")

  # Consolidate passive base
  base_file = consolidate_passive_sources(output_dir, domain)

  # 5. Alterx (Offline permutations)
  perm_file = output_dir / "2_offline_permutations.txt"
  has_base = base_file.exists() and base_file.stat().st_size > 0
  if args.no_permutations:
    print("[*] Skipping alterx (--no-permutations).")
    perm_file.write_text("", encoding="utf-8")
  elif not has_base:
    print("[!] No base subdomains; skipping alterx.")
    perm_file.write_text("", encoding="utf-8")
  elif not run_tool(
      ["alterx", "-silent"],
      output_file=perm_file,
      stdin_file=base_file,
      timeout=args.timeout,
      stderr_file=logs_dir / "alterx.err",
  ):
    failures.append("alterx")

  # 6. Merge & Enforce Scope
  generate_and_enforce_scope(
      base_file, perm_file, output_dir, in_scope_rules, out_of_scope_rules
  )

  if failures:
    print(f"[!] Stage(s) failed: {', '.join(failures)} (logs in {logs_dir}/)")


if __name__ == "__main__":
  try:
    main()
  except KeyboardInterrupt:
    print("\n[!] Interrupted.")
    sys.exit(130)
