"""Logwarden CLI — scan server logs for attacks.

Usage:
    python main.py                                   # scans sample_logs/
    python main.py --auth /var/log/auth.log --access /var/log/nginx/access.log
"""
import argparse
import json
from datetime import datetime
from pathlib import Path

from logwarden.parsers import parse_auth_log, parse_access_log
from logwarden.detectors import run_all

COLORS = {"CRITICAL": "\033[41;97;1m", "HIGH": "\033[91;1m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


def main():
    here = Path(__file__).parent / "sample_logs"
    ap = argparse.ArgumentParser(description="Logwarden — detect attacks in server logs")
    ap.add_argument("--auth", default=here / "auth.log", type=Path, help="SSH auth.log")
    ap.add_argument("--access", default=here / "access.log", type=Path, help="nginx/Apache access.log")
    ap.add_argument("--year", default=datetime.now().year, type=int, help="year for auth.log timestamps")
    ap.add_argument("--out", default="findings.json", type=Path, help="where to save findings (JSON)")
    args = ap.parse_args()

    auth_lines = args.auth.read_text(errors="replace").splitlines() if args.auth.exists() else []
    access_lines = args.access.read_text(errors="replace").splitlines() if args.access.exists() else []
    ssh, web = parse_auth_log(auth_lines, args.year), parse_access_log(access_lines)
    findings = run_all(ssh, web)

    print(f"\n{BOLD}🛡  LOGWARDEN{RESET}  scanned {len(auth_lines) + len(access_lines):,} log lines "
          f"({len(ssh)} SSH events, {len(web)} web requests)\n")
    if not findings:
        print("✅ No attacks detected.")
    for f in findings:
        print(f"{COLORS[f.severity]} {f.severity} {RESET} {BOLD}{f.attack}{RESET}  from {f.ip}")
        print(f"   {f.summary}")
        print(f"   {DIM}{f.count} events · {f.first_seen} → {f.last_seen}{RESET}\n")

    counts = {s: sum(f.severity == s for f in findings) for s in COLORS}
    print("Summary: " + " · ".join(f"{n} {s}" for s, n in counts.items() if n))
    args.out.write_text(json.dumps([f.to_dict() for f in findings], indent=2))
    print(f"{DIM}Findings saved to {args.out}{RESET}\n")


if __name__ == "__main__":
    main()
