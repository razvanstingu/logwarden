"""Parse raw log lines into structured events."""
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote


@dataclass
class SSHEvent:
    time: datetime
    ip: str
    user: str
    kind: str          # "failed" | "accepted" | "invalid_user"
    raw: str


@dataclass
class WebEvent:
    time: datetime
    ip: str
    method: str
    path: str          # URL-decoded path + query
    status: int
    user_agent: str
    raw: str


_SSH_TS = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: (?P<msg>.*)$")
_SSH_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
_SSH_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")

_NGINX = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


def parse_auth_log(lines, year: int):
    """Parse an OpenSSH auth.log. Syslog has no year, so it is passed in."""
    events = []
    for line in lines:
        m = _SSH_TS.match(line.strip())
        if not m:
            continue
        time = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
        msg = m["msg"]
        for pattern, kind in ((_SSH_FAILED, "failed"), (_SSH_ACCEPTED, "accepted"), (_SSH_INVALID, "invalid_user")):
            hit = pattern.search(msg)
            if hit:
                events.append(SSHEvent(time, hit["ip"], hit["user"], kind, line.strip()))
                break
    return events


def parse_access_log(lines):
    """Parse an nginx/Apache 'combined' access log."""
    events = []
    for line in lines:
        m = _NGINX.match(line.strip())
        if not m:
            continue
        time = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
        path = unquote(unquote(m["path"]))  # double-decode catches %252f tricks
        events.append(WebEvent(time, m["ip"], m["method"], path, int(m["status"]), m["ua"], line.strip()))
    return events
