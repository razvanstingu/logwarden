# 🛡 Logwarden

**AI-assisted security analyst for server logs.** Logwarden reads SSH and web server logs, detects attacks, and explains them in plain language.

> Status: v0.3, with detection engine, AI incident reports and an interactive dashboard.

## What it detects

| Attack | Source | Severity |
|---|---|---|
| SSH brute-force followed by a successful login (compromise) | `auth.log` | 🔴 CRITICAL |
| SSH brute-force (burst) | `auth.log` | 🟠 HIGH |
| SSH slow brute-force (evades rate limits) | `auth.log` | 🟡 MEDIUM |
| SSH username enumeration | `auth.log` | 🟡 MEDIUM |
| SQL injection attempts | `access.log` | 🟠 HIGH |
| Path traversal (`../../etc/passwd`) | `access.log` | 🟠 HIGH |
| Vulnerability scanners (`.env`, `.git`, `wp-admin`...) | `access.log` | 🟡 MEDIUM / 🟠 HIGH if something is exposed |

## Quick start

```bash
python generate_logs.py        # creates sample_logs/ with simulated attacks
python main.py --year 2026     # scan them
```

Scan real logs:

```bash
python main.py --auth /var/log/auth.log --access /var/log/nginx/access.log
```

Findings are printed to the terminal and saved to `findings.json`.

### AI incident report

```bash
cp .env.example .env           # then paste your API key into .env
python report.py               # Gemini (free tier), English
python report.py --lang Romanian
python report.py --provider claude
```

The LLM reads `findings.json` and writes `report.md` with a TL;DR, a timeline, plain-language explanations, an action plan with exact Linux commands, and hardening tips. Works with **Google Gemini** or **Anthropic Claude**, so you can switch with one setting.

### Dashboard

```bash
python dashboard.py --year 2026   # builds dashboard.html and opens it in your browser
```

A single self-contained HTML page: attack origins on a world map (IP geolocation via ip-api.com), severity breakdown, traffic over time (normal vs attacker), an attack timeline, every finding with its raw log evidence, and the AI report.

## How it works

1. **Parsers** (`logwarden/parsers.py`) turn raw OpenSSH and nginx/Apache "combined" log lines into structured events. URLs are double-decoded to catch `%252f` evasion tricks.
2. **Detectors** (`logwarden/detectors.py`) apply rules such as a sliding-window count for brute-force, regex signatures for SQLi and traversal, and sensitive-path probing for scanners. They also correlate events: a brute-force followed by a successful login from the same IP is escalated to CRITICAL.
3. **AI layer** (`logwarden/ai_report.py`) sends only the structured findings to an LLM, never the raw logs. It is cheaper, faster and more private. The model is instructed to use only facts from the findings, so it does not invent IPs or events.

Pure Python standard library, with no dependencies.

## Author

Răzvan Stîngu, AI & security, Timișoara
