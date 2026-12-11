"""Rule-based attack detection. Each detector returns a list of Finding objects."""
import re
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import timedelta

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Finding:
    severity: str
    attack: str
    ip: str
    count: int
    first_seen: str
    last_seen: str
    summary: str
    evidence: list = field(default_factory=list)   # a few raw log lines

    def to_dict(self):
        return asdict(self)


def _max_in_window(times, window: timedelta) -> int:
    """Largest number of events that fall inside any sliding window."""
    times, best, left = sorted(times), 0, 0
    for right, t in enumerate(times):
        while t - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _fmt(t):
    return t.strftime("%Y-%m-%d %H:%M:%S")


# ---------------- SSH ----------------

def detect_ssh_bruteforce(events, burst=10, burst_window=timedelta(minutes=5), slow_total=20):
    failed, accepted = defaultdict(list), defaultdict(list)
    for e in events:
        if e.kind == "failed":
            failed[e.ip].append(e)
        elif e.kind == "accepted":
            accepted[e.ip].append(e)
    findings = []
    for ip, fails in failed.items():
        times = [e.time for e in fails]
        peak = _max_in_window(times, burst_window)
        fast, slow = peak >= burst, len(fails) >= slow_total
        if not (fast or slow):
            continue
        last_fail = max(times)
        success = [a for a in accepted.get(ip, []) if a.time >= min(times) and a.time - last_fail < timedelta(minutes=30)]
        users = sorted({e.user for e in fails})
        rate = f"peak {peak} attempts in 5 min" if fast else f"{len(fails)} attempts spread over time (slow brute-force)"
        if success:
            findings.append(Finding(
                "CRITICAL", "SSH brute-force → SUCCESSFUL LOGIN", ip, len(fails), _fmt(min(times)), _fmt(success[0].time),
                f"{len(fails)} failed passwords for {', '.join(users)}, then logged in as '{success[0].user}'. "
                f"Server is likely compromised.",
                [fails[0].raw, fails[-1].raw, success[0].raw]))
        else:
            findings.append(Finding(
                "HIGH" if fast else "MEDIUM", "SSH brute-force" if fast else "SSH slow brute-force", ip, len(fails),
                _fmt(min(times)), _fmt(last_fail),
                f"{rate} against user(s): {', '.join(users[:5])}. No successful login.",
                [fails[0].raw, fails[-1].raw]))
    return findings


def detect_ssh_user_enum(events, min_users=5):
    by_ip = defaultdict(list)
    for e in events:
        if e.kind == "invalid_user":
            by_ip[e.ip].append(e)
    findings = []
    for ip, evs in by_ip.items():
        users = sorted({e.user for e in evs})
        if len(users) >= min_users:
            findings.append(Finding(
                "MEDIUM", "SSH username enumeration", ip, len(evs),
                _fmt(min(e.time for e in evs)), _fmt(max(e.time for e in evs)),
                f"Tried {len(users)} non-existent usernames ({', '.join(users[:6])}...). Typical bot dictionary attack.",
                [evs[0].raw, evs[-1].raw]))
    return findings


# ---------------- WEB ----------------

SENSITIVE_PATHS = re.compile(
    r"(/\.env|/\.git|/\.aws|/\.htpasswd|/\.DS_Store|wp-login|wp-admin|xmlrpc|phpmyadmin|"
    r"phpunit|/actuator|/server-status|backup\.zip|\.sql$|config\.php|/cgi-bin)", re.I)
SQLI = re.compile(r"('|\")\s*(or|and)\s+['\"\d]|union\s+select|;\s*drop\s+table|sleep\s*\(|--\s*$|'\s*$|version\(\)", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini", re.I)
TOOL_UA = re.compile(r"sqlmap|nikto|zgrab|nmap|masscan|nuclei|gobuster|dirbuster|wpscan", re.I)


def detect_web_scan(events, min_probes=5, min_404=15):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)
    findings = []
    for ip, evs in by_ip.items():
        probes = [e for e in evs if SENSITIVE_PATHS.search(e.path)]
        not_found = [e for e in evs if e.status == 404]
        if len(probes) >= min_probes or len(not_found) >= min_404:
            hit = [e for e in probes if e.status == 200]
            tools = {m.group(0) for e in evs if (m := TOOL_UA.search(e.user_agent))}
            findings.append(Finding(
                "HIGH" if hit else "MEDIUM", "Web vulnerability scan", ip, len(evs),
                _fmt(min(e.time for e in evs)), _fmt(max(e.time for e in evs)),
                f"Probed {len({e.path for e in probes})} sensitive paths (.env, .git, wp-admin...), "
                f"{len(not_found)} returned 404" + (f". Tool: {', '.join(tools)}" if tools else "") +
                (f". ⚠ {len(hit)} returned 200!" if hit else ". Nothing exposed."),
                [e.raw for e in probes[:3]]))
    return findings


def _pattern_detector(events, regex, severity, attack, describe):
    by_ip = defaultdict(list)
    for e in events:
        if regex.search(e.path):
            by_ip[e.ip].append(e)
    findings = []
    for ip, evs in by_ip.items():
        errors = sum(e.status >= 500 for e in evs)
        findings.append(Finding(
            severity, attack, ip, len(evs), _fmt(min(e.time for e in evs)), _fmt(max(e.time for e in evs)),
            describe(evs, errors), [e.raw for e in evs[:3]]))
    return findings


def detect_sqli(events):
    return _pattern_detector(
        events, SQLI, "HIGH", "SQL injection attempt",
        lambda evs, err: f"{len(evs)} requests with SQL payloads (UNION SELECT, OR 1=1, SLEEP...). "
                         + (f"{err} caused a 500 error — app may be vulnerable!" if err else "No server errors."))


def detect_traversal(events):
    return _pattern_detector(
        events, TRAVERSAL, "HIGH", "Path traversal attempt",
        lambda evs, err: f"{len(evs)} requests trying to read system files (/etc/passwd, win.ini) via ../ sequences.")


def run_all(ssh_events, web_events):
    findings = (detect_ssh_bruteforce(ssh_events) + detect_ssh_user_enum(ssh_events) +
                detect_web_scan(web_events) + detect_sqli(web_events) + detect_traversal(web_events))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], -f.count))
