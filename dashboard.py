"""Logwarden dashboard — builds a self-contained dashboard.html from your logs + AI report.

Usage:
    python dashboard.py --year 2026        # then open dashboard.html in your browser
"""
import argparse
import json
import webbrowser
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from logwarden.parsers import parse_auth_log, parse_access_log
from logwarden.detectors import run_all
from logwarden.geo import geolocate

BIN = timedelta(minutes=15)


def activity_histogram(ssh, web, attacker_ips):
    """Events per 15-minute bucket, split into normal vs attacker traffic."""
    events = [(e.time, e.ip) for e in ssh] + [(e.time, e.ip) for e in web]
    if not events:
        return []
    start = min(t for t, _ in events).replace(minute=0, second=0)
    normal, attack = Counter(), Counter()
    for t, ip in events:
        b = int((t - start) / BIN)
        (attack if ip in attacker_ips else normal)[b] += 1
    n_bins = max(list(normal) + list(attack)) + 1
    return [{"t": (start + i * BIN).strftime("%H:%M"), "normal": normal[i], "attack": attack[i]} for i in range(n_bins)]


def main():
    here = Path(__file__).parent
    ap = argparse.ArgumentParser(description="Build the Logwarden HTML dashboard")
    ap.add_argument("--auth", default=here / "sample_logs" / "auth.log", type=Path)
    ap.add_argument("--access", default=here / "sample_logs" / "access.log", type=Path)
    ap.add_argument("--year", default=datetime.now().year, type=int)
    ap.add_argument("--report", default=here / "report.md", type=Path, help="AI report from report.py")
    ap.add_argument("--server", default="web01 · Timișoara", help="label for your server on the map")
    ap.add_argument("--server-lat", default=45.7489, type=float)
    ap.add_argument("--server-lon", default=21.2087, type=float)
    ap.add_argument("--out", default=here / "dashboard.html", type=Path)
    ap.add_argument("--no-open", action="store_true", help="don't open the browser")
    args = ap.parse_args()

    auth = args.auth.read_text(errors="replace").splitlines() if args.auth.exists() else []
    access = args.access.read_text(errors="replace").splitlines() if args.access.exists() else []
    ssh, web = parse_auth_log(auth, args.year), parse_access_log(access)
    findings = [f.to_dict() for f in run_all(ssh, web)]
    attackers = sorted({f["ip"] for f in findings})

    print(f"🛡  {len(findings)} findings from {len(attackers)} IPs — locating attackers...")
    geo = geolocate(attackers, here / "geo_cache.json")

    data = {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "server": {"label": args.server, "lat": args.server_lat, "lon": args.server_lon},
        "stats": {"lines": len(auth) + len(access), "ssh": len(ssh), "web": len(web),
                  "attackers": len(attackers), "findings": len(findings)},
        "findings": findings,
        "geo": geo,
        "histogram": activity_histogram(ssh, web, set(attackers)),
        "report": args.report.read_text(encoding="utf-8") if args.report.exists() else "",
    }
    template = (here / "logwarden" / "dashboard_template.html").read_text(encoding="utf-8")
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    args.out.write_text(template.replace("/*__DATA__*/null", payload), encoding="utf-8")
    print(f"✅ Dashboard written → {args.out}")
    if not args.no_open:
        webbrowser.open(args.out.resolve().as_uri())


if __name__ == "__main__":
    main()
