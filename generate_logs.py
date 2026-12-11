"""Generate realistic test logs (SSH auth.log + nginx access.log) with simulated attacks.

Usage:
    python generate_logs.py            # writes sample_logs/auth.log and sample_logs/access.log
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
OUT = Path(__file__).parent / "sample_logs"
START = datetime(2026, 12, 8, 9, 0, 0)

LEGIT_USERS = ["razvan", "deploy", "andrei"]
LEGIT_IPS = ["192.168.1.10", "192.168.1.22", "86.124.33.18"]
COMMON_USERNAMES = ["admin", "root", "test", "oracle", "ubuntu", "user", "guest",
                    "postgres", "ftp", "pi", "support", "mysql"]
PAGES = ["/", "/about", "/pricing", "/contact", "/blog", "/blog/ai-agents",
         "/static/app.js", "/static/style.css", "/favicon.ico", "/api/health"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Safari/604.1",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Firefox/133.0"]


def syslog_ts(t: datetime) -> str:
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"


def ssh_line(t, msg):
    return f"{syslog_ts(t)} web01 sshd[{random.randint(1000, 65000)}]: {msg}"


def nginx_line(t, ip, method, path, status, ua):
    ts = t.strftime("%d/%b/%Y:%H:%M:%S +0200")
    size = random.randint(150, 9000) if status == 200 else random.randint(120, 300)
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def gen_auth():
    events = []
    # Normal activity across the day
    for _ in range(40):
        t = START + timedelta(minutes=random.randint(0, 600), seconds=random.randint(0, 59))
        user, ip = random.choice(LEGIT_USERS), random.choice(LEGIT_IPS)
        if random.random() < 0.1:  # a human typo now and then
            events.append((t, ssh_line(t, f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")))
            t += timedelta(seconds=8)
        events.append((t, ssh_line(t, f"Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")))

    # ATTACK 1: brute-force on root that SUCCEEDS (compromise)
    ip, t = "45.33.12.7", START + timedelta(hours=2, minutes=14)
    for _ in range(180):
        t += timedelta(seconds=random.uniform(0.5, 1.5))
        events.append((t, ssh_line(t, f"Failed password for root from {ip} port {random.randint(40000, 60000)} ssh2")))
    t += timedelta(seconds=2)
    events.append((t, ssh_line(t, f"Accepted password for root from {ip} port 51877 ssh2")))

    # ATTACK 2: username enumeration / credential stuffing (fails)
    ip, t = "103.152.79.41", START + timedelta(hours=4, minutes=3)
    for _ in range(60):
        t += timedelta(seconds=random.uniform(1, 4))
        u = random.choice(COMMON_USERNAMES)
        events.append((t, ssh_line(t, f"Invalid user {u} from {ip} port {random.randint(40000, 60000)}")))
        events.append((t, ssh_line(t, f"Failed password for invalid user {u} from {ip} port {random.randint(40000, 60000)} ssh2")))

    # ATTACK 3: slow brute-force (stays under naive thresholds per minute)
    ip, t = "91.240.118.9", START + timedelta(hours=1)
    for _ in range(25):
        t += timedelta(seconds=random.uniform(60, 120))
        events.append((t, ssh_line(t, f"Failed password for deploy from {ip} port {random.randint(40000, 60000)} ssh2")))

    events.sort(key=lambda e: e[0])
    return [line for _, line in events]


def gen_access():
    events = []
    # Normal visitors
    for _ in range(400):
        t = START + timedelta(minutes=random.randint(0, 600), seconds=random.randint(0, 59))
        ip = f"{random.randint(5, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        page = random.choice(PAGES)
        status = 200 if random.random() > 0.03 else 404
        events.append((t, nginx_line(t, ip, "GET", page, status, random.choice(UAS))))

    # ATTACK 4: vulnerability scanner hunting for secrets/admin panels
    ip, t = "185.220.101.4", START + timedelta(hours=3, minutes=40)
    probes = ["/.env", "/.git/config", "/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/admin",
              "/config.php", "/backup.zip", "/db.sql", "/.aws/credentials", "/server-status",
              "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/env", "/.DS_Store",
              "/api/v1/users", "/xmlrpc.php", "/cgi-bin/luci", "/.htpasswd", "/debug", "/console"]
    for p in probes * 2:
        t += timedelta(seconds=random.uniform(0.2, 1))
        events.append((t, nginx_line(t, ip, "GET", p, 404 if p != "/admin" else 403, "Mozilla/5.0 zgrab/0.x")))

    # ATTACK 5: SQL injection attempts against the blog
    ip, t = "212.70.149.66", START + timedelta(hours=5, minutes=12)
    payloads = ["/blog?id=1'", "/blog?id=1%27%20OR%20%271%27=%271", "/blog?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
                "/blog?id=1;%20DROP%20TABLE%20posts--", "/blog?id=1%20AND%20SLEEP(5)", "/blog?id=1%27%20OR%201=1--",
                "/search?q=%27%20UNION%20SELECT%20null,version()--"]
    for p in payloads:
        t += timedelta(seconds=random.uniform(2, 6))
        events.append((t, nginx_line(t, ip, "GET", p, random.choice([500, 200, 400]), "sqlmap/1.8.3#stable")))

    # ATTACK 6: path traversal
    ip, t = "45.95.147.12", START + timedelta(hours=6, minutes=30)
    for p in ["/static/../../../../etc/passwd", "/download?file=../../../etc/shadow",
              "/download?file=..%2F..%2F..%2Fetc%2Fpasswd", "/images/..%252f..%252f..%252fwindows/win.ini"]:
        t += timedelta(seconds=random.uniform(1, 3))
        events.append((t, nginx_line(t, ip, "GET", p, 400, "curl/8.5.0")))

    events.sort(key=lambda e: e[0])
    return [line for _, line in events]


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    auth, access = gen_auth(), gen_access()
    (OUT / "auth.log").write_text("\n".join(auth) + "\n")
    (OUT / "access.log").write_text("\n".join(access) + "\n")
    print(f"Wrote {len(auth)} lines to sample_logs/auth.log and {len(access)} lines to sample_logs/access.log")
