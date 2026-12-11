"""AI layer: turns Logwarden findings into a human-readable incident report.

Works with Google Gemini (free tier) or Anthropic Claude. Pure standard library (urllib).
"""
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path

SYSTEM_PROMPT = """You are a senior SOC (Security Operations Center) analyst.
You receive JSON findings produced by Logwarden, a rule-based log analyzer, from one Linux web server.
Write a concise incident report in Markdown for the server owner, who is NOT a security expert.

Structure:
# Incident Report
## TL;DR
2-3 sentences: is the server compromised? What is the single most urgent thing to do right now?
## Timeline
Chronological bullet list of what happened (time, IP, what they did).
## Findings
For each finding, ordered by severity: what it is in plain words, why it matters, and whether it succeeded.
Connect related findings (e.g. the same IP doing several things).
## Action plan
Numbered list, most urgent first. Include exact Linux commands where useful
(e.g. ufw/iptables blocks, fail2ban, passwd, checking `last`, `~/.ssh/authorized_keys`, crontab).
## Hardening recommendations
3-5 bullets to prevent this in future.

Rules: only use facts from the findings; do not invent IPs, times or events. If something is uncertain, say so.
Write the report in {language}."""


def load_env(path: Path = Path(".env")):
    """Minimal .env loader: KEY=value lines, ignores comments. Does not override real env vars."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


class APIError(RuntimeError):
    def __init__(self, code, body):
        super().__init__(f"API error {code}: {body[:500]}")
        self.code = code


RETRYABLE = {429, 500, 502, 503, 504, 408}   # rate limit / overloaded / temporary errors / timeout
TIMEOUT = int(os.environ.get("AI_TIMEOUT", "90"))


def _post(url, payload, headers, retries=3):
    """POST JSON with retries and exponential backoff on temporary errors."""
    for attempt in range(retries):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            err = APIError(e.code, e.read().decode(errors="replace"))
            if e.code not in RETRYABLE or attempt == retries - 1:
                raise err from None
            wait = 2 * 2 ** attempt
            print(f"   ⏳ busy ({e.code}), retrying in {wait}s...")
            time.sleep(wait)
        except (socket.timeout, TimeoutError):
            raise APIError(408, f"no answer after {TIMEOUT}s") from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, (socket.timeout, TimeoutError)):
                raise APIError(408, f"no answer after {TIMEOUT}s") from None
            raise RuntimeError(f"Network error: {e.reason}. Check your internet connection.") from None


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"API error {e.code}: {e.read().decode(errors='replace')[:500]}") from None


# ---------------- Gemini ----------------

GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta"


def gemini_models(key: str) -> list[str]:
    """Ask Google which models exist; return Flash models newest first, then Flash-Lite ones."""
    data = _get(f"{GEMINI_BASE}/models?pageSize=1000", {"x-goog-api-key": key})
    flash, lite = [], []
    for m in data.get("models", []):
        name = m["name"].removeprefix("models/")
        if "generateContent" not in m.get("supportedGenerationMethods", []):
            continue
        match = re.fullmatch(r"gemini-([\d.]+)-flash(-lite)?", name)   # skips live, tts, image, preview...
        if not match:
            continue
        version = tuple(int(x) for x in match.group(1).split("."))
        (lite if match.group(2) else flash).append((version, name))
    if not flash and not lite:
        raise RuntimeError("No Gemini Flash model found. Set GEMINI_MODEL in .env manually.")
    newest = lambda xs: [n for _, n in sorted(xs, reverse=True)]
    return newest(flash)[:3] + newest(lite)[:3]


def call_gemini(system: str, user: str) -> tuple[str, str]:
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise RuntimeError("GEMINI_API_KEY is missing. Put it in the .env file.")
    fixed = os.environ.get("GEMINI_MODEL")
    models = [fixed] if fixed else gemini_models(key)
    base = {"systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}]}
    # Low "thinking" = much faster answers; a report from structured findings doesn't need deep reasoning.
    fast = {**base, "generationConfig": {"thinkingConfig": {"thinkingLevel": "low"}}}
    last_error = None
    for model in models:
        print(f"   → trying {model}")
        url, headers = f"{GEMINI_BASE}/models/{model}:generateContent", {"x-goog-api-key": key}
        try:
            try:
                data = _post(url, fast, headers)
            except APIError as e:
                if e.code != 400:               # model doesn't support thinkingLevel -> send plain request
                    raise
                data = _post(url, base, headers)
        except APIError as e:
            if e.code not in RETRYABLE:
                raise
            last_error = e
            reason = "too slow" if e.code == 408 else "unavailable"
            print(f"   ✗ {model} {reason}, falling back to an older model")
            continue
        parts = data["candidates"][0]["content"]["parts"]
        return "".join(p.get("text", "") for p in parts), model
    raise RuntimeError(f"All Gemini models are busy right now, try again in a few minutes. Last error: {last_error}")


# ---------------- Claude ----------------

def call_claude(system: str, user: str) -> tuple[str, str]:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY is missing. Put it in the .env file.")
    model = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5")
    data = _post("https://api.anthropic.com/v1/messages",
                 {"model": model, "max_tokens": 4000, "system": system,
                  "messages": [{"role": "user", "content": user}]},
                 {"x-api-key": key, "anthropic-version": "2023-06-01"})
    return "".join(b.get("text", "") for b in data["content"]), model


PROVIDERS = {"gemini": call_gemini, "claude": call_claude}


def generate_report(findings: list, provider: str = "gemini", language: str = "English") -> tuple[str, str]:
    if not findings:
        return "# Incident Report\n\nNo attacks detected. ✅", "none"
    system = SYSTEM_PROMPT.format(language=language)
    user = "Logwarden findings (JSON):\n\n" + json.dumps(findings, indent=2)
    return PROVIDERS[provider](system, user)
