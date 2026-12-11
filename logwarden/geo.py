"""IP geolocation via ip-api.com (free, no key). Results are cached in geo_cache.json."""
import json
import urllib.request
from pathlib import Path

FIELDS = "status,query,country,countryCode,city,lat,lon,isp"


def is_private(ip: str) -> bool:
    a, b, *_ = (int(x) for x in ip.split("."))
    return a in (10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)


def geolocate(ips, cache_path: Path = Path("geo_cache.json")) -> dict:
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    todo = [ip for ip in ips if ip not in cache and not is_private(ip)]
    if todo:
        try:
            req = urllib.request.Request(
                f"http://ip-api.com/batch?fields={FIELDS}",
                data=json.dumps(todo[:100]).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                for r in json.loads(resp.read()):
                    if r.get("status") == "success":
                        cache[r["query"]] = {k: r.get(k) for k in ("country", "countryCode", "city", "lat", "lon", "isp")}
            cache_path.write_text(json.dumps(cache, indent=2))
        except Exception as e:  # offline or rate-limited: the dashboard still works without the map pins
            print(f"   ⚠ geolocation unavailable ({e}); map will show no pins")
    return {ip: cache[ip] for ip in ips if ip in cache}
