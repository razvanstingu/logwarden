"""logwarden AI report — reads findings.json and writes an incident report with an LLM.

Usage:
    python report.py                       # Gemini, English
    python report.py --lang Romanian       # report in Romanian
    python report.py --provider claude     # use Claude instead of Gemini
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

from logwarden.ai_report import load_env, generate_report


def main():
    here = Path(__file__).parent
    load_env(here / ".env")

    ap = argparse.ArgumentParser(description="Generate an AI incident report from logwarden findings")
    ap.add_argument("--findings", default="findings.json", type=Path)
    ap.add_argument("--provider", default=os.environ.get("AI_PROVIDER", "gemini"), choices=["gemini", "claude"])
    ap.add_argument("--lang", default="English", help="report language, e.g. English or Romanian")
    ap.add_argument("--out", default="report.md", type=Path)
    args = ap.parse_args()

    if not args.findings.exists():
        sys.exit(f"❌ {args.findings} not found. Run `python main.py` first.")
    findings = json.loads(args.findings.read_text(encoding="utf-8"))

    print(f"🤖 Sending {len(findings)} findings to {args.provider}...")
    start = time.time()
    try:
        report, model = generate_report(findings, args.provider, args.lang)
    except Exception as e:
        sys.exit(f"❌ {e}")

    args.out.write_text(report, encoding="utf-8")
    print(f"✅ Report written by {model} in {time.time() - start:.1f}s → {args.out}\n")
    print(report)


if __name__ == "__main__":
    main()
