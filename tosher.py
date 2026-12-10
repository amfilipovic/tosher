import argparse
import bisect
import csv
import fnmatch
import hashlib
import io
import json
import math
import multiprocessing
import os
import re
import signal
import stat
import subprocess
import sys
import time
from collections import defaultdict
from contextlib import nullcontext
from datetime import datetime, timezone

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, DownloadColumn, Progress, SpinnerColumn, TextColumn, TimeRemainingColumn, TransferSpeedColumn
from rich.table import Table
from rich.text import Text

OUT_TTY = sys.stdout.isatty()
c = Console(highlight=False) if OUT_TTY else Console(stderr=True, highlight=False)
VERSION = "1.0"

MAX_SIZE = 10 * 1000 * 1000
PEEK_SIZE = 8 * 1024
LINE_BACK = 256
LINE_AHEAD = 1024
BATCH_FILES = 64
BATCH_BYTES = 2 * 1024 * 1024
POOL_MIN_FILES = 3000
POOL_MIN_BYTES = 50 * 1000 * 1000
PANEL_WIDTH = 70

EXIT_SUCCESS = 0
EXIT_FAILED = 1
EXIT_ERROR = 2

IGNORE_FILE = ".tosherignore"
IGNORE_MARK = b"tosher:ignore"
FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
GIT_SAFE = ["-c", "core.quotePath=false", "-c", "core.fsmonitor=false"]
HUNK = re.compile(rb"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

JUNK_NAMES = {
    ".DS_Store", ".localized", ".Spotlight-V100", ".Trashes", ".fseventsd",
    ".TemporaryItems", ".DocumentRevisions-V100", ".VolumeIcon.icns",
    ".AppleDouble", ".AppleDB", ".AppleDesktop", ".apdisk",
    ".com.apple.timemachine.donotpresent", "Icon\r",
    "Thumbs.db", "ehthumbs.db", "desktop.ini", "$RECYCLE.BIN",
}
DEV_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".gradle", ".terraform", ".next", ".nuxt", ".cache", ".eggs",
}

CONF_ENDS = (
    ".env", ".envrc", ".ini", ".cfg", ".conf", ".cnf", ".properties", ".yml", ".yaml",
    ".sh", ".bash", ".zsh", ".txt", ".log", ".md",
)

SECRET_WORDS = (
    rb"(?:passw(?:or)?d|passwd|pwd|passphrase|(?<![a-z])pass|lozink[aeu]|zapork[aeu]|secret|token|credentials?|apikey|(?<=[_-])salt"
    rb"|(?:api|app|auth|access|secret|private|encryption|signing|master|license)[_-]?key)"
)
SECRET_NAME = rb"[A-Za-z0-9_.-]{0,40}?" + SECRET_WORDS + rb"(?:[_-]?(?:base|value|plain|text|str|string|[0-9]{1,2}))?"
SECRET_KEY = (
    rb"(?<![A-Za-z0-9_.-])(?P<pre>" + SECRET_NAME + rb")[\"']?\]?"
    rb"(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_.\[\], |]{0,30}?(?=[ \t]*=))?[ \t]*(?:=>|:=|=|:)[ \t]*"
)
SECRET_QUOTED = rb"(?P<q>[\"'`])(?P<s>(?:(?!(?P=q))[^\r\n]){8,256})(?P=q)"
SECRET_BARE = rb"(?P<u>[^\s\"'`,;]{8,256})"
SECRET_CALL = (
    rb"\(\s*[\"'](?P<pre2>" + SECRET_NAME + rb")[\"']\s*,\s*(?P<q2>[\"'])(?P<s2>(?:(?!(?P=q2))[^\r\n]){8,256})(?P=q2)\s*\)"
)
SECRET_TAG = rb"(?i)<(?P<pre>[A-Za-z0-9_.:-]{0,40}?" + SECRET_WORDS + rb")(?:\s[^<>]*)?>(?P<s>[^<>\s]{8,256})</"

RULES = [
    {
        "id": "private-key", "name": "Private key", "keys": [b"private key"], "hide": True,
        "re": rb"(?P<pre>-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:\\[rn]|[\s\"'+,])*"
              rb"(?:[A-Za-z-]+: [^\r\n\\]+(?:\\[rn]|\s)+)*(?P<s>[A-Za-z0-9+/=]{32,64})",
    },
    {
        "id": "aws-access-key", "name": "AWS access key", "keys": [b"akia", b"asia", b"abia", b"acca"],
        "re": rb"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
    },
    {
        "id": "aws-secret-key", "name": "AWS secret key", "keys": [b"aws"], "lines": True, "check": "random",
        "re": rb"(?i)aws[\w.-]{0,24}secret[\w.-]{0,24}[\"']?\s*(?:=>|:=|=|:)\s*[\"']?(?P<s>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
    },
    {
        "id": "github-token", "name": "GitHub token",
        "keys": [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"],
        "re": rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b",
    },
    {
        "id": "gitlab-token", "name": "GitLab token", "keys": [b"glpat-", b"gldt-", b"glrt-"],
        "re": rb"\bgl(?:pat|dt|rt)-[A-Za-z0-9_-]{20,}",
    },
    {
        "id": "slack-token", "name": "Slack token", "keys": [b"xox"],
        "re": rb"\bxox[abeoprs]-[0-9A-Za-z]{8,}-[0-9A-Za-z-]{10,}",
    },
    {
        "id": "slack-webhook", "name": "Slack webhook", "keys": [b"hooks.slack.com"],
        "re": rb"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_+-]{30,}",
    },
    {
        "id": "discord-webhook", "name": "Discord webhook", "keys": [b"/api/webhooks/"],
        "re": rb"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}",
    },
    {
        "id": "stripe-key", "name": "Stripe live key", "keys": [b"k_live_"],
        "re": rb"\b[sr]k_live_[A-Za-z0-9]{20,}",
    },
    {
        "id": "google-api-key", "name": "Google API key", "keys": [b"aiza"],
        "re": rb"\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
    },
    {
        "id": "google-oauth-secret", "name": "Google OAuth client secret", "keys": [b"gocspx-"],
        "re": rb"\bGOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])",
    },
    {
        "id": "azure-storage-key", "name": "Azure storage key", "keys": [b"accountkey="],
        "re": rb"(?i)AccountKey=(?P<s>[A-Za-z0-9+/]{86}==)",
    },
    {
        "id": "openai-key", "name": "OpenAI API key", "keys": [b"sk-"],
        "re": rb"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
    },
    {
        "id": "anthropic-key", "name": "Anthropic API key", "keys": [b"sk-ant-"],
        "re": rb"\bsk-ant-[a-z0-9]{2,12}-[A-Za-z0-9_-]{80,}",
    },
    {
        "id": "huggingface-token", "name": "Hugging Face token", "keys": [b"hf_"],
        "re": rb"\bhf_[A-Za-z0-9]{34}\b",
    },
    {
        "id": "npm-token", "name": "npm token", "keys": [b"npm_", b"_auth", b"_password"],
        "re": rb"(?m)\bnpm_[A-Za-z0-9]{36}\b|^(?://[^\s=]+:)?(?:_authToken|_auth|_password)[ \t]*=[ \t]*[\"']?(?P<s>[A-Za-z0-9_=+/-]{16,})",
    },
    {
        "id": "pypi-token", "name": "PyPI token", "keys": [b"pypi-ageichlwas5vcmc"],
        "re": rb"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}",
    },
    {
        "id": "docker-token", "name": "Docker Hub token", "keys": [b"dckr_pat_"],
        "re": rb"\bdckr_pat_[A-Za-z0-9_-]{27}(?![A-Za-z0-9_-])",
    },
    {
        "id": "docker-auth", "name": "Docker registry login", "keys": [b"\"auth\""], "lines": True, "check": "value",
        "re": rb"\"auth\"\s*:\s*\"(?P<s>[A-Za-z0-9+/]{16,}={0,2})\"",
    },
    {
        "id": "sendgrid-key", "name": "SendGrid API key", "keys": [b"sg."],
        "re": rb"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])",
    },
    {
        "id": "telegram-token", "name": "Telegram bot token", "keys": [b":aa"],
        "re": rb"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])",
    },
    {
        "id": "digitalocean-token", "name": "DigitalOcean token", "keys": [b"_v1_"],
        "re": rb"\bdo[opr]_v1_[a-f0-9]{64}\b",
    },
    {
        "id": "shopify-token", "name": "Shopify token", "keys": [b"shp"],
        "re": rb"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b",
    },
    {
        "id": "atlassian-token", "name": "Atlassian API token", "keys": [b"atatt3"],
        "re": rb"\bATATT3[A-Za-z0-9_=-]{150,}",
    },
    {
        "id": "grafana-token", "name": "Grafana token", "keys": [b"glsa_", b"glc_"],
        "re": rb"\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b|\bglc_[A-Za-z0-9+/]{32,}={0,2}",
    },
    {
        "id": "vault-token", "name": "HashiCorp Vault token", "keys": [b"hvs."],
        "re": rb"\bhvs\.[A-Za-z0-9_-]{90,}",
    },
    {
        "id": "postman-key", "name": "Postman API key", "keys": [b"pmak-"],
        "re": rb"\bPMAK-[A-Fa-f0-9]{24}-[A-Fa-f0-9]{34}\b",
    },
    {
        "id": "age-key", "name": "age secret key", "keys": [b"age-secret-key-1"],
        "re": rb"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
    },
    {
        "id": "jwt", "name": "JSON Web Token", "keys": [b"eyj"],
        "re": rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    },
    {
        "id": "password-hash", "name": "Password hash", "keys": [b"$2", b"$5$", b"$6$", b"$argon2"],
        "re": rb"\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$[56]\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}"
              rb"|\$argon2(?:id|i|d)\$v=[0-9]+\$[^$\s]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+",
    },
    {
        "id": "connection-string", "name": "Connection string password", "keys": [b"password=", b"pwd="], "lines": True, "check": "value",
        "re": rb"(?i)(?:server|data source|host|user id|uid|database|initial catalog)\s*=[^\r\n]{0,200}?;\s*(?P<pre>(?:password|pwd)\s*=\s*)(?P<s>[^;\s\"'&]{4,128})",
    },
    {
        "id": "command-password", "name": "Password in a command", "keys": [b"curl", b"sshpass", b"mysql", b"mariadb"], "lines": True, "check": "value",
        "re": rb"(?P<pre>\bcurl\b[^\r\n|;]{0,200}?\s(?:-u|--user)[ =]+[\"']?[^\s:\"']{1,64}:)(?P<s>[^\s\"']{4,128})"
              rb"|(?P<pre2>\bsshpass\s+-p\s*[\"']?)(?P<s2>[^\s\"']{4,128})"
              rb"|(?P<pre3>\b(?:mysql|mariadb)[a-z_-]*\b[^\r\n|;]{0,200}?\s-p)(?P<s3>[^\s\"']{4,128})",
    },
    {
        "id": "url-password", "name": "Password in URL", "keys": [b"://"], "lines": True, "check": "url",
        "re": rb"(?P<pre>\b[A-Za-z][A-Za-z0-9+.-]{1,15}://(?P<user>[^\s:/@\"'<>`]{0,64}):)(?P<s>[^\s:/@\"'<>`]{3,128})(?P<post>@[A-Za-z0-9.-]+)",
    },
    {
        "id": "authorization-header", "name": "Authorization header", "keys": [b"authorization"], "lines": True, "check": "random",
        "re": rb"(?i)\bAuthorization[\"']?\s*[:=]\s*[\"']?(?:Basic|Bearer|Token)\s+(?P<s>[A-Za-z0-9+/=._~-]{20,})",
    },
    {
        "id": "generic-secret", "name": "Generic secret", "keys": [b"pass", b"pwd", b"secret", b"token", b"credential", b"key", b"salt", b"lozink", b"zapork"],
        "lines": True, "check": "generic", "label": True,
        "re": rb"(?i)(?:" + SECRET_KEY + SECRET_QUOTED + rb"|" + SECRET_CALL + rb")",
        "re_conf": rb"(?i)(?:" + SECRET_KEY + rb"(?:" + SECRET_QUOTED + rb"|" + SECRET_BARE + rb")|" + SECRET_CALL + rb")",
    },
    {
        "id": "xml-secret", "name": "Secret in XML", "keys": [b"pass", b"pwd", b"secret", b"token", b"credential", b"key", b"salt", b"lozink", b"zapork"],
        "lines": True, "check": "generic", "label": True,
        "re": SECRET_TAG,
    },
]

FILE_RULES = [
    {
        "id": "env-file", "name": "Environment file",
        "re": r"^(?!.*\.(?:example|sample|template|tpl|tmpl|dist|defaults?|schema)$)(?:\.env(?:\..+)?|.+\.env)$",
    },
    {
        "id": "key-store-file", "name": "Key store file",
        "re": r"^.+\.(?:p12|pfx|jks|keystore|kdbx|kdb|ppk)$",
    },
    {
        "id": "credentials-file", "name": "Credentials file",
        "re": r"^(?:\.netrc|_netrc|\.git-credentials|\.pgpass|\.htpasswd|\.pypirc|master\.key)$",
    },
    {
        "id": "history-file", "name": "Command history file",
        "re": r"^\.(?:bash|zsh|sh|python|psql|mysql|sqlite|node_repl)_history$",
    },
    {
        "id": "terraform-state", "name": "Terraform state file",
        "re": r"^.+\.tfstate(?:\.backup)?$",
    },
]

for rule in RULES:
    rule["rx"] = re.compile(rule["re"])
    if "re_conf" in rule:
        rule["rx_conf"] = re.compile(rule["re_conf"])
for rule in FILE_RULES:
    rule["rx"] = re.compile(rule["re"], re.IGNORECASE)

RULE_IDS = [r["id"] for r in RULES] + [r["id"] for r in FILE_RULES]
RULE_NAMES = {r["id"]: r["name"] for r in RULES + FILE_RULES}

PLACEHOLDER_START = "$%{<[(!@&*#^"
PLACEHOLDER = re.compile(
    r"example|sample|placeholder|dummy|change.?me|changethis|redacted|your[_-]?|xxxx|\*\*\*|\.\.\.|\$\{|\{\{|\}\}|\{[a-z0-9_.]*\}|%\(|%s"
    r"|not.?a.?real|insert|replace|^test|test$|^enc\[|^(?:os|env|process|secrets|vault|config|settings)\."
    r"|^\$[a-z_(]|^<.*>$|^\[.*\]$|^\^.*\$$|^[@:&*][a-z_.]+$|%[a-z0-9_]+%"
)
DUMMY_WORDS = {
    "", "password", "passwd", "pass", "pwd", "pw", "secret", "token", "key", "apikey", "test", "foo", "bar", "foobar",
    "qwerty", "abc", "abcd", "abcdef", "user", "username", "null", "none", "nil", "true", "false", "undefined", "empty",
}
KNOWN_SAMPLES = ("EXAMPLE", "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIi")
PATH_LIKE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|(?:~|\.{1,2})?/[\w.-]+/)", re.IGNORECASE)
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
NOT_SECRET_NAME = re.compile(r"csrf|xsrf|anti-?forgery|requestverification", re.IGNORECASE)
WORDY_PART = re.compile(r"^(?:[A-Za-z]+[0-9]{0,2}|[0-9]{1,2})$")
CODE_LIKE = re.compile(r"[()\[\]]|^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")


def fail(msg):
    c.print(f"[red]Error:[/red] {msg}", soft_wrap=True)
    sys.exit(EXIT_ERROR)


def usage_error(message):
    fail(f"{escape(message[:1].upper() + message[1:])}.")


def print_header(title, subtitle=""):
    body = f"[bold cyan]{title}[/bold cyan] [dim]v{VERSION}[/dim]"
    if subtitle:
        body += f"\n[dim]{subtitle}[/dim]"
    width = min(max(PANEL_WIDTH, len(Text.from_markup(subtitle).plain) + 4), max(PANEL_WIDTH, c.width))
    c.print(Panel(body, border_style="cyan", width=width, padding=(0, 1)))


def print_summary(title, rows):
    summary = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
    summary.add_column(style="dim", width=12)
    summary.add_column()
    for label, value in rows:
        summary.add_row(label, value)
    c.print(Panel(summary, title=f"[cyan]{title}[/cyan]", border_style="dim", title_align="left", width=PANEL_WIDTH))


def print_problems(problems, limit=15):
    for path, reason in problems[:limit]:
        c.print(f"  [red]✗[/red] Failed: {escape(shown(path))} [dim]({escape(reason)})[/dim]", soft_wrap=True)
    if len(problems) > limit:
        c.print(f"  [dim]... and {len(problems) - limit:,} more[/dim]")


def human_size(n):
    n = float(n)
    if n < 1000:
        return f"{int(n)} B"
    for unit in ["kB", "MB", "GB", "TB", "PB"]:
        n /= 1000
        if n < 1000 or unit == "PB":
            return f"{n:.1f} {unit}" if n >= 100 else f"{n:.2f} {unit}"


def human_time(seconds):
    if seconds < 0.001:
        return "<1ms"
    if seconds < 0.9995:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def parse_size(text):
    m = re.match(r"^\s*([0-9]*\.?[0-9]+)\s*([kmgtp]?)(i?)b?\s*$", text, re.IGNORECASE)
    if not m:
        fail(f"Cannot read size '{escape(text)}'. Examples: 500k, 10M, 2G.")
    base = 1024 if m.group(3) else 1000
    return int(float(m.group(1)) * base ** " kmgtp".index(m.group(2).lower() or " "))


def split_list(values):
    items = []
    for value in values or []:
        items += [v.strip() for v in value.split(",") if v.strip()]
    return items


def compile_globs(patterns):
    if not patterns:
        return None
    return re.compile("|".join(fnmatch.translate(p) for p in patterns), re.IGNORECASE)


def is_text(path):
    try:
        path.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def shown(path):
    if is_text(path):
        return path
    return path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def printable(text):
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def write_stdout(text):
    sys.stdout.buffer.write(text.encode("utf-8", "surrogateescape"))
    sys.stdout.buffer.flush()


def write_file(path, text):
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def check_output(path, force):
    if os.path.isdir(path):
        fail(f"'{escape(path)}' is a directory.")
    if os.path.exists(path) and not force:
        fail(f"'{escape(path)}' already exists. Use [cyan]-f[/cyan] to overwrite.")
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        fail(f"Directory '{escape(parent)}' does not exist.")
    if not os.access(parent, os.W_OK):
        fail(f"Cannot write to '{escape(parent)}'.")


def save_output(path, text):
    try:
        write_file(path, text)
    except OSError as e:
        fail(f"Cannot write '{escape(path)}': {escape(e.strerror or str(e))}")


def absolute(path, cwd):
    return path if os.path.isabs(path) else os.path.normpath(os.path.join(cwd, path))


def add_timestamp(path, ts):
    if not ts:
        return path
    root, ext = os.path.splitext(path)
    return f"{root}{ts}{ext}"


def entropy(text):
    counts = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def is_placeholder(text, bare):
    low = text.lower()
    if (bare and text[0] in PLACEHOLDER_START) or PLACEHOLDER.search(low):
        return True
    return low.rstrip("0123456789") in DUMMY_WORDS


def is_jumble(text):
    # Letters only, but not words: few vowels, a long run of consonants, and case changes too often for a camelCase name.
    if len(text) < 12 or not text.isalpha() or text.islower() or text.isupper():
        return False
    vowels = sum(1 for ch in text if ch in "aeiouAEIOU")
    turns = sum(1 for x, y in zip(text, text[1:]) if x.islower() != y.islower())
    return vowels < len(text) * 0.3 and turns >= len(text) / 4 and re.search(r"[^aeiouAEIOU]{5}", text) is not None


def is_wordy(text):
    parts = re.split(r"[_.-]", text)
    return len(parts) > 1 and all(WORDY_PART.match(p) for p in parts)


def is_secret(kind, text, bare, other):
    if any(sample in text for sample in KNOWN_SAMPLES):
        return False
    if not kind:
        return len(set(text)) >= 8
    if is_placeholder(text, bare):
        return False
    if kind == "value":
        return len(set(text)) >= 3
    if kind == "url":
        return text != other and len(set(text)) >= 3
    if not re.search(r"[A-Za-z]", text) or not (re.search(r"[^A-Za-z_.\-/:=+ ]", text) or is_jumble(text)):
        return False
    if kind == "random":
        return entropy(text) >= 3.0
    if PATH_LIKE.match(text) or ENV_NAME.match(text) or is_wordy(text) or NOT_SECRET_NAME.search(other):
        return False
    if " " in text and sum(1 for ch in text if not ch.isalpha() and ch != " ") < len(text) / 4:
        return False
    if bare and CODE_LIKE.search(text):
        return False
    key = re.sub(r"[^a-z0-9]", "", other.lower())
    value = re.sub(r"[^a-z0-9]", "", text.lower())
    if value.startswith(key) and not re.search(r"[0-9]", value[len(key):]):
        return False
    return entropy(text) >= 2.5


def is_config(name):
    low = name.lower()
    return "." not in low.lstrip(".") or low.startswith(".env") or low.endswith(CONF_ENDS)


def mask(text):
    n = min(4, len(text) // 4)
    return text[:n] + "*" * min(len(text) - n, 12)


def fingerprint(rule_id, text):
    return hashlib.sha256(f"{rule_id}\0{text}".encode("utf-8", "surrogateescape")).hexdigest()[:16]


def key_lines(data, low, keys):
    spans = []
    for key in keys:
        pos = low.find(key)
        while pos != -1:
            start = max(data.rfind(b"\n", 0, pos) + 1, pos - LINE_BACK)
            end = data.find(b"\n", pos)
            end = min(len(data) if end == -1 else end, pos + LINE_AHEAD)
            spans.append((start, end))
            pos = low.find(key, end)
    spans.sort()
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def scan_data(data, conf, cfg):
    low = data.lower()
    hits = []
    taken = []
    marked = 0
    for rule in RULES:
        if rule["id"] not in cfg["rules"] or not any(key in low for key in rule["keys"]):
            continue
        rx = rule["rx_conf"] if conf and "rx_conf" in rule else rule["rx"]
        spans = key_lines(data, low, rule["keys"]) if rule.get("lines") else [(0, len(data))]
        for start, end in spans:
            for m in rx.finditer(data, start, end):
                groups = m.groupdict()
                bare = groups.get("u") is not None
                part = next((g for g in ("u", "s", "s2", "s3") if groups.get(g) is not None), 0)
                a, b = m.span(part)
                # A more specific rule earlier in the list keeps the match; later rules do not report the same text again.
                at = bisect.bisect_left(taken, (a, b))
                if (at and taken[at - 1][1] > a) or (at < len(taken) and taken[at][0] < b):
                    continue
                text = data[a:b].decode("utf-8", "replace")
                pre = (groups.get("pre") or groups.get("pre2") or groups.get("pre3") or b"").decode("utf-8", "replace")
                other = groups["user"].decode("utf-8", "replace") if "user" in groups else pre
                if not is_secret(rule.get("check"), text, bare, other):
                    continue
                taken.insert(at, (a, b))
                if cfg["marks"]:
                    line_end = data.find(b"\n", m.start())
                    if IGNORE_MARK in data[data.rfind(b"\n", 0, m.start()) + 1:len(data) if line_end == -1 else line_end]:
                        marked += 1
                        continue
                post = (groups.get("post") or b"").decode("utf-8", "replace")
                hits.append((m.start(), rule["id"], pre, text, post))
    hits.sort()
    found = []
    line = 1
    last = 0
    for pos, rule_id, pre, text, post in hits:
        line += data.count(b"\n", last, pos)
        last = pos
        found.append((line, rule_id, pre, text, post))
    return found, marked


def scan_bytes(data, name, cfg):
    size = len(data)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            data = data.decode("utf-16").encode("utf-8")
        except UnicodeError:
            pass
    if not cfg["binary"] and b"\0" in data[:PEEK_SIZE]:
        return "binary", [], 0, size
    found, marked = scan_data(data, is_config(name), cfg)
    return "ok", found, marked, size


def scan_file(path, name, cfg):
    limit = cfg["max_size"]
    try:
        with open(path, "rb") as f:
            data = f.read(PEEK_SIZE)
            if not cfg["binary"] and b"\0" in data and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
                return "binary", [], 0, 0
            if len(data) == PEEK_SIZE:
                data += f.read(limit + 1 - PEEK_SIZE) if limit else f.read()
    except OSError as e:
        return "error", e.strerror or str(e), 0, 0
    if limit and len(data) > limit:
        return "large", [], 0, 0
    return scan_bytes(data, name, cfg)


def file_hits(name, rel, cfg):
    return [(0, rule["id"], "", rel, "") for rule in FILE_RULES if rule["id"] in cfg["rules"] and rule["rx"].match(name)]


def new_filter(junk=False, dev=False, follow=False):
    return {
        "junk": junk, "dev": dev, "follow": follow,
        "include": None, "ignore": None, "exts": None, "depth": 0,
        "skipped": defaultdict(int),
    }


def is_ignored(flt, rel, prefix=""):
    rx = flt["ignore"]
    if not rx:
        return False
    path = ""
    for part in rel.split("/"):
        path = f"{path}/{part}" if path else part
        if rx.match(part) or rx.match(path) or (prefix and rx.match(prefix + path)):
            return True
    return False


def is_wanted(flt, name, rel):
    if flt["exts"] and os.path.splitext(name)[1][1:].lower() not in flt["exts"]:
        return False
    if flt["include"] and not (flt["include"].match(name) or flt["include"].match(rel)):
        return False
    return True


def is_skipped(flt, name, rel, path, is_dir):
    skipped = flt["skipped"]
    if not flt["junk"] and (name in JUNK_NAMES or name.startswith("._")):
        skipped["junk"] += 1
        return True
    if not flt["dev"]:
        if is_dir and (name in DEV_DIRS or name.endswith(".egg-info")):
            skipped["dev"] += 1
            return True
        if not is_dir and name.endswith((".pyc", ".pyo")):
            skipped["dev"] += 1
            return True
    if flt["ignore"] and (flt["ignore"].match(name) or flt["ignore"].match(rel) or flt["ignore"].match(path)):
        skipped["ignored"] += 1
        return True
    if is_dir:
        return False
    return not is_wanted(flt, name, rel)


def skipped_text(flt):
    labels = {
        "subdir": "subdirectories", "junk": "junk", "dev": "dev", "symlink": "symlinks",
        "ignored": "ignored", "binary": "binary", "large": "too large",
    }
    total = sum(flt["skipped"].values())
    if not total:
        return ""
    counts = flt["skipped"]
    return f"{total:,} ({', '.join(f'{labels[k]} {counts[k]:,}' for k in labels if counts[k])})"


def new_entry(path, rel, st):
    return {"path": path, "rel": rel, "name": os.path.basename(rel), "size": st.st_size, "data": None}


def walk(root, flt, problems):
    norm = os.path.normpath(root)
    prefix = "" if norm == "." else os.path.join(norm, "")
    seen_dirs = set()
    stack = [("", 1)]
    while stack:
        rel_dir, depth = stack.pop()
        dir_prefix = prefix + (rel_dir + "/" if rel_dir else "")
        try:
            with os.scandir(dir_prefix or ".") as it:
                items = sorted(it, key=lambda de: de.name)
        except OSError as e:
            problems.append((dir_prefix or ".", e.strerror or str(e)))
            continue
        subdirs = []
        for de in items:
            name = de.name
            rel = f"{rel_dir}/{name}" if rel_dir else name
            try:
                if de.is_symlink():
                    if not flt["follow"]:
                        flt["skipped"]["symlink"] += 1
                        continue
                    is_dir = de.is_dir()
                else:
                    is_dir = de.is_dir(follow_symlinks=False)
                if is_skipped(flt, name, rel, dir_prefix + name, is_dir):
                    continue
                if is_dir:
                    if flt["depth"] and depth >= flt["depth"]:
                        flt["skipped"]["subdir"] += 1
                        continue
                    if flt["follow"]:
                        st = de.stat()
                        if (st.st_dev, st.st_ino) in seen_dirs:
                            continue
                        seen_dirs.add((st.st_dev, st.st_ino))
                    subdirs.append(rel)
                    continue
                st = de.stat(follow_symlinks=flt["follow"])
                if not stat.S_ISREG(st.st_mode):
                    continue
                yield new_entry(dir_prefix + name, rel, st)
            except OSError as e:
                problems.append((dir_prefix + name, e.strerror or str(e)))
        for sub in reversed(subdirs):
            stack.append((sub, depth + 1))


def run_git(args, cwd):
    try:
        return subprocess.run(["git", *GIT_SAFE, *args], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        fail("git is not installed.")


def git_error(result):
    text = result.stderr.decode("utf-8", "replace").strip().splitlines()
    return escape(text[-1] if text else "git failed")


def git_root(target):
    start = target if os.path.isdir(target) else os.path.dirname(os.path.abspath(target))
    if not os.path.isdir(start):
        fail(f"'{escape(target)}' does not exist.")
    result = run_git(["rev-parse", "--show-toplevel"], start)
    if result.returncode:
        fail(f"'{escape(target)}' is not inside a git repository.")
    return os.fsdecode(result.stdout.rstrip(b"\n"))


def git_files(root, flt, problems):
    result = run_git(["ls-files", "-z", "--cached", "--others", "--exclude-standard"], root)
    if result.returncode:
        fail(f"'{escape(root)}' is not inside a git repository.")
    norm = os.path.normpath(root)
    prefix = "" if norm == "." else os.path.join(norm, "")
    beyond = set()
    for rel in dict.fromkeys(os.fsdecode(p) for p in result.stdout.split(b"\0") if p):
        parts = rel.split("/")
        if flt["depth"] and len(parts) > flt["depth"]:
            beyond.add("/".join(parts[:flt["depth"]]))
            continue
        if is_ignored(flt, rel, prefix):
            flt["skipped"]["ignored"] += 1
            continue
        if not is_wanted(flt, parts[-1], rel):
            continue
        try:
            st = os.lstat(prefix + rel)
            if stat.S_ISLNK(st.st_mode):
                if not flt["follow"]:
                    flt["skipped"]["symlink"] += 1
                    continue
                st = os.stat(prefix + rel)
            if stat.S_ISREG(st.st_mode):
                yield new_entry(prefix + rel, rel, st)
        except FileNotFoundError:
            continue
        except OSError as e:
            problems.append((prefix + rel, e.strerror or str(e)))
    flt["skipped"]["subdir"] += len(beyond)


def collect(targets, flt, use_git, show):
    entries = []
    problems = []
    with (c.status("[cyan]Scanning...", spinner="dots") if show else nullcontext()) as status:
        for target in targets:
            try:
                st = os.stat(target)
            except OSError as e:
                problems.append((target, e.strerror or str(e)))
                continue
            if stat.S_ISDIR(st.st_mode):
                for entry in git_files(target, flt, problems) if use_git else walk(target, flt, problems):
                    entries.append(entry)
                    if status and len(entries) % 1000 == 0:
                        status.update(f"[cyan]Scanning...[/cyan] [dim]{len(entries):,} files[/dim]")
            elif stat.S_ISREG(st.st_mode):
                entries.append(new_entry(os.path.normpath(target), os.path.basename(target), st))
            else:
                problems.append((target, "Not a regular file"))
    if len(targets) > 1:
        cwd = os.getcwd()
        seen = set()
        unique = []
        for entry in entries:
            key = absolute(entry["path"], cwd)
            if key not in seen:
                seen.add(key)
                unique.append(entry)
        entries = unique
    entries.sort(key=lambda e: e["path"])
    return entries, problems


def staged_entries(root, flt, limit, problems):
    result = run_git(["diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACM"], root)
    if result.returncode:
        fail(git_error(result))
    fields = result.stdout.split(b"\0")
    wanted = []
    for meta, raw in zip(fields[0::2], fields[1::2]):
        parts = meta.split()
        if len(parts) < 5 or parts[1] in (b"160000", b"120000"):
            continue
        rel = os.fsdecode(raw)
        if is_ignored(flt, rel):
            flt["skipped"]["ignored"] += 1
            continue
        if is_wanted(flt, os.path.basename(rel), rel):
            wanted.append((rel, parts[3]))
    if not wanted:
        return []
    names = b"".join(sha + b"\n" for _, sha in wanted)
    sizes = subprocess.run(["git", *GIT_SAFE, "cat-file", "--batch-check"], cwd=root, input=names, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    entries = []
    for (rel, sha), line in zip(wanted, sizes.stdout.splitlines()):
        parts = line.split()
        if len(parts) != 3 or parts[1] != b"blob":
            problems.append((rel, "Cannot read the staged content"))
            continue
        entry = {"path": rel, "rel": rel, "name": os.path.basename(rel), "size": int(parts[2]), "data": b"", "sha": sha}
        entries.append(entry)
    small = [e for e in entries if not limit or e["size"] <= limit]
    if small:
        blobs = subprocess.run(["git", *GIT_SAFE, "cat-file", "--batch"], cwd=root, input=b"".join(e["sha"] + b"\n" for e in small), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = blobs.stdout
        pos = 0
        for entry in small:
            end = out.find(b"\n", pos)
            if end == -1:
                problems.append((entry["path"], "Cannot read the staged content"))
                continue
            entry["data"] = out[end + 1:end + 1 + entry["size"]]
            pos = end + 2 + entry["size"]
    entries.sort(key=lambda e: e["path"])
    return entries


def unquote_git(raw):
    if not raw.startswith(b'"'):
        return raw
    codes = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v"}
    return re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m.group(1), 8)]) if len(m.group(1)) == 3 else codes.get(m.group(1), m.group(1)), raw[1:-1])


def read_history(root, on_commit, on_file):
    cmd = [
        "git", *GIT_SAFE, "log", "--all", "--reverse", "-m", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
        "--no-renames", "--no-show-signature", "--src-prefix=a/", "--dst-prefix=b/", "--date=short", "--format=%x00%H %ad",
    ]
    proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    commit = date = ""
    path = None
    added = False
    lines = []
    nums = []
    minus = plus = lineno = 0
    try:
        for raw in proc.stdout:
            if minus or plus:
                if raw[:1] == b"\\":
                    continue
                if minus and raw[:1] == b"-":
                    minus -= 1
                    continue
                if plus and raw[:1] == b"+":
                    plus -= 1
                    lines.append(raw[1:].rstrip(b"\n"))
                    nums.append(lineno)
                    lineno += 1
                    continue
                minus = plus = 0
            if raw[:1] == b"\0" or raw.startswith(b"diff --git "):
                if path is not None:
                    on_file(commit, date, path, added, lines, nums)
                path = None
                added = False
                lines = []
                nums = []
                if raw[:1] == b"\0":
                    last = commit
                    commit, _, date = raw[1:].decode("ascii", "replace").strip().partition(" ")
                    if commit != last:
                        on_commit(commit)
            elif raw.startswith(b"new file mode"):
                added = True
            elif raw.startswith(b"+++ "):
                name = unquote_git(raw[4:].rstrip(b"\n").rstrip(b"\t"))
                path = os.fsdecode(name[2:]) if name.startswith(b"b/") else None
            elif raw.startswith(b"@@ "):
                m = HUNK.match(raw)
                if m:
                    minus = int(m.group(1)) if m.group(1) is not None else 1
                    lineno = int(m.group(2))
                    plus = int(m.group(3)) if m.group(3) is not None else 1
        if path is not None:
            on_file(commit, date, path, added, lines, nums)
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
        error = proc.stderr.read()
        proc.stderr.close()
        proc.wait()
    if proc.returncode and b"does not have any commits" not in error:
        fail(escape((error.decode("utf-8", "replace").strip().splitlines() or ["git log failed"])[-1]))


def read_ignore_file(folder):
    try:
        with open(os.path.join(folder, IGNORE_FILE), encoding="utf-8", errors="surrogateescape") as f:
            lines = [line.split(" #")[0].strip() for line in f if line.strip() and not line.lstrip().startswith("#")]
    except OSError:
        return [], set()
    prints = {line.lower() for line in lines if FINGERPRINT.match(line.lower())}
    return [line.rstrip("/") for line in lines if line.lower() not in prints and line.rstrip("/")], prints


def pool_init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def pool_batch(job):
    start, cfg, items = job
    return start, [("large", [], 0, 0) if large else scan_file(path, name, cfg) for path, name, large in items]


def make_batches(entries, cfg):
    limit = cfg["max_size"]
    start = 0
    items = []
    size = 0
    for i, entry in enumerate(entries):
        items.append((entry["path"], entry["name"], bool(limit and entry["size"] > limit)))
        size += entry["size"]
        if len(items) >= BATCH_FILES or size >= BATCH_BYTES:
            yield start, cfg, items
            start = i + 1
            items = []
            size = 0
    if items:
        yield start, cfg, items


def run_scanning(entries, cfg, jobs, show, on_result):
    limit = cfg["max_size"]
    total = sum(e["size"] for e in entries if not limit or e["size"] <= limit)
    use_pool = (
        jobs > 1 and entries and entries[0]["data"] is None and not os.environ.get("TOSHER_NO_PROCS")
        and (len(entries) >= POOL_MIN_FILES or total >= POOL_MIN_BYTES)
    )
    start_time = time.monotonic()
    progress = None
    task = None
    done = 0
    done_bytes = 0
    last = 0.0
    pool = None

    def step(entry, result):
        nonlocal progress, task, done, done_bytes, last
        on_result(entry, result)
        done += 1
        done_bytes += entry["size"] if result[0] != "large" else 0
        now = time.monotonic()
        if not show or now - last < 0.05:
            return
        last = now
        if progress is None and now - start_time > 0.25:
            progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(bar_width=None),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(compact=True),
                TextColumn("[dim]{task.fields[files]}[/dim]"),
                console=c, transient=True,
            )
            task = progress.add_task("[cyan]Scanning...", total=total or 1, files="")
            progress.start()
        if progress is not None:
            progress.update(task, completed=done_bytes, files=f"{done:,}/{len(entries):,} files")

    try:
        if use_pool:
            try:
                pool = multiprocessing.get_context("spawn").Pool(max(2, min(jobs, len(entries) // 500 or 2)), initializer=pool_init)
            except (OSError, ValueError):
                pool = None
        if pool is not None:
            for start, results in pool.imap(pool_batch, make_batches(entries, cfg)):
                for entry, result in zip(entries[start:start + len(results)], results):
                    step(entry, result)
        else:
            for entry in entries:
                if limit and entry["size"] > limit:
                    step(entry, ("large", [], 0, 0))
                elif entry["data"] is not None:
                    step(entry, scan_bytes(entry["data"], entry["name"], cfg))
                else:
                    step(entry, scan_file(entry["path"], entry["name"], cfg))
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()
        if progress is not None:
            progress.stop()
    return time.monotonic() - start_time


def render(rule_id, pre, text, post, reveal):
    rule = next((r for r in RULES if r["id"] == rule_id), None)
    if rule is None:
        return ""
    if rule.get("hide"):
        return printable(pre)
    body = text if reveal else mask(text)
    if rule.get("label"):
        return printable(f"{pre} = {body}")
    return printable(f"{pre}{body}{post}")


def plain_line(finding):
    where = finding["path"] + (f":{finding['line']}" if finding["line"] else "")
    if finding["commit"]:
        where = f"{finding['commit'][:8]}:{where}"
    return f"{where}: {finding['rule']} {finding['fingerprint']}" + (f" {finding['match']}" if finding["match"] else "")


def print_finding(finding):
    if not OUT_TTY:
        write_stdout(plain_line(finding) + "\n")
        return
    where = escape(shown(finding["path"])) + (f":{finding['line']}" if finding["line"] else "")
    match = f"  [yellow]{escape(finding['match'])}[/yellow]" if finding["match"] else ""
    commit = f"  [dim]{finding['commit'][:8]} {finding['date']}[/dim]" if finding["commit"] else ""
    c.print(f"[red]✗[/red] {finding['name']}: {where}{match}  [dim]{finding['fingerprint']}[/dim]{commit}", soft_wrap=True)


def run_scan(args):
    parser = argparse.ArgumentParser(prog="tosher", add_help=False)
    parser.add_argument("targets", nargs="*")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-d", "--depth", type=int, default=0)
    parser.add_argument("-g", "--git", action="store_true")
    parser.add_argument("-o", "--output", metavar="FILE")
    parser.add_argument("-f", "--force", action="store_true")
    parser.add_argument("-t", "--timestamp", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("-L", "--follow", action="store_true")
    parser.add_argument("-A", "--all", action="store_true")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--junk", action="store_true")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--binary", action="store_true")
    parser.add_argument("--ext", action="append")
    parser.add_argument("--include", action="append")
    parser.add_argument("--ignore", action="append")
    parser.add_argument("--max-size")
    parser.add_argument("--only", action="append")
    parser.add_argument("--skip", action="append")
    parser.add_argument("--reveal", action="store_true")
    parser.add_argument("--no-ignore", action="store_true")
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--csv", metavar="FILE")
    parser.add_argument("--dry-run", action="store_true")
    parser.error = usage_error
    opts, unknown = parser.parse_known_args(args)

    if unknown:
        fail(f"Unknown option: {escape(unknown[0])}")
    if opts.jobs < 1:
        fail("--jobs requires a positive integer.")
    if opts.staged and opts.history:
        fail("Only one of --staged and --history can be used.")
    if opts.history and opts.dry_run:
        fail("--dry-run cannot be combined with --history.")

    only = split_list(opts.only)
    skip = split_list(opts.skip)
    for rule_id in only + skip:
        if rule_id not in RULE_IDS:
            fail(f"Unknown rule '{escape(rule_id)}'. List the rules with [cyan]tosher rules[/cyan].")
    rules = frozenset(r for r in RULE_IDS if (not only or r in only) and r not in skip)
    if not rules:
        fail("No rules left to use.")

    limit = parse_size(opts.max_size) if opts.max_size else MAX_SIZE
    cfg = {"rules": rules, "max_size": limit, "binary": opts.binary or opts.all, "marks": not opts.no_ignore}

    targets = opts.targets or ["."]
    from_git = opts.staged or opts.history
    if from_git and len(targets) > 1:
        fail("--staged and --history take one repository.")
    if targets == ["-"]:
        if from_git or opts.git:
            fail("Standard input cannot be combined with git options.")
        targets = []

    ts = f"_{datetime.now().strftime('%Y%m%d-%H%M%S')}" if opts.timestamp else ""
    report = add_timestamp(opts.output, ts) if opts.output else None
    json_file = add_timestamp(opts.json, ts) if opts.json and opts.json != "-" else opts.json
    csv_file = add_timestamp(opts.csv, ts) if opts.csv and opts.csv != "-" else opts.csv
    if json_file == "-" and csv_file == "-":
        fail("Only one of --json and --csv can be written to stdout.")
    if not opts.dry_run:
        for out in [report, json_file, csv_file]:
            if out and out != "-":
                check_output(out, opts.force)

    flt = new_filter(opts.junk or opts.all, opts.dev or opts.all, opts.follow)
    flt["include"] = compile_globs(split_list(opts.include))
    flt["exts"] = {x.lower().lstrip(".") for x in split_list(opts.ext)} or None
    flt["depth"] = opts.depth if opts.depth > 0 else (0 if opts.recursive else 1)

    root = git_root(targets[0]) if from_git else None
    patterns = split_list(opts.ignore)
    prints = set()
    if not opts.no_ignore:
        folders = [".", root] if from_git else ["."] + [t for t in targets if os.path.isdir(t)]
        for folder in dict.fromkeys(os.path.abspath(d) for d in folders):
            more, marks = read_ignore_file(folder)
            patterns += more
            prints |= marks
    flt["ignore"] = compile_globs(patterns)

    single = len(targets) == 1 and os.path.isfile(targets[0]) and not from_git
    stdout_sink = json_file == "-" or csv_file == "-"
    listing = not opts.quiet and not stdout_sink
    show = c.is_terminal and not single and bool(targets)
    mode = "history" if opts.history else "staged" if opts.staged else ""
    title = f"tosher · {mode}" if mode else "tosher"

    if show:
        if from_git:
            where = root
        else:
            where = ", ".join(targets) if len(targets) <= 3 else f"{len(targets)} targets"
            where += "  ·  recursive" if flt["depth"] != 1 else ""
            where += "  ·  git" if opts.git else ""
        print_header(title, f"{escape(where)}  ·  {plural(len(rules), 'rule')}")

    start_time = time.monotonic()
    cwd = os.getcwd()
    found = []
    problems = []
    seen = set()
    tally = {"scanned": 0, "bytes": 0, "ignored": 0, "commits": 0}

    def add(path, hits, commit="", date=""):
        for line, rule_id, pre, text, post in hits:
            mark = fingerprint(rule_id, text)
            if mark in prints:
                tally["ignored"] += 1
                continue
            if commit:
                if (path, rule_id, mark) in seen:
                    continue
                seen.add((path, rule_id, mark))
            finding = {
                "path": path, "line": line, "rule": rule_id, "name": RULE_NAMES[rule_id],
                "match": render(rule_id, pre, text, post, opts.reveal), "fingerprint": mark,
                "commit": commit, "date": date,
            }
            found.append(finding)
            if listing:
                print_finding(finding)

    def on_result(entry, result):
        state, hits, marked, size = result
        add(entry["path"], file_hits(entry["name"], entry["rel"], cfg))
        if state == "error":
            problems.append((entry["path"], hits))
        elif state in ("binary", "large"):
            flt["skipped"][state] += 1
        else:
            tally["scanned"] += 1
            tally["bytes"] += size
            tally["ignored"] += marked
            add(entry["path"], hits)

    if opts.history:
        def on_commit(commit):
            tally["commits"] += 1
            if status and tally["commits"] % 50 == 0:
                status.update(f"[cyan]Reading history...[/cyan] [dim]{tally['commits']:,} commits[/dim]")

        def on_file(commit, date, path, added, lines, nums):
            name = os.path.basename(path)
            if is_ignored(flt, path):
                flt["skipped"]["ignored"] += 1
                return
            if not is_wanted(flt, name, path):
                return
            if added:
                add(path, file_hits(name, path, cfg), commit, date)
            if not lines:
                return
            data = b"\n".join(lines)
            if limit and len(data) > limit:
                flt["skipped"]["large"] += 1
                return
            state, hits, marked, size = scan_bytes(data, name, cfg)
            if state == "binary":
                flt["skipped"]["binary"] += 1
                return
            tally["scanned"] += 1
            tally["bytes"] += size
            tally["ignored"] += marked
            add(path, [(nums[line - 1], rule_id, pre, text, post) for line, rule_id, pre, text, post in hits], commit, date)

        with (c.status("[cyan]Reading history...", spinner="dots") if show else nullcontext()) as status:
            read_history(root, on_commit, on_file)
        entries = []
    elif not targets:
        on_result({"path": "-", "rel": "-", "name": "-"}, scan_bytes(sys.stdin.buffer.read(), "-", cfg))
        if not found and not opts.quiet and OUT_TTY:
            c.print("[green]✓[/green] No secrets found.")
        entries = []
    else:
        if opts.staged:
            entries = staged_entries(root, flt, limit, problems)
        else:
            entries, problems = collect(targets, flt, opts.git, show)
            outputs = {absolute(p, cwd) for p in [report, json_file, csv_file] if p and p != "-"}
            if outputs:
                entries = [e for e in entries if absolute(e["path"], cwd) not in outputs]

        if not entries:
            print_problems(problems)
            skipped = skipped_text(flt)
            c.print("[yellow]Nothing to scan.[/yellow]" + (f" [dim]Skipped: {skipped}[/dim]" if skipped else ""))
            if flt["skipped"]["subdir"]:
                c.print("Use [cyan]-r[/cyan] to search subdirectories.")
            sys.exit(EXIT_ERROR if problems else EXIT_SUCCESS)

        if opts.dry_run:
            if not opts.quiet:
                if OUT_TTY:
                    for entry in entries:
                        state = "too large" if limit and entry["size"] > limit else human_size(entry["size"])
                        c.print(f"[cyan]→[/cyan] [DRY-RUN] {escape(shown(entry['path']))} [dim]({state})[/dim]", soft_wrap=True)
                else:
                    write_stdout("".join(e["path"] + "\n" for e in entries))
            print_problems(problems)
            if c.is_terminal:
                rows = [
                    ("Would scan", f"[green]{sum(1 for e in entries if not limit or e['size'] <= limit):,}[/green]"),
                    ("Size", human_size(sum(e["size"] for e in entries if not limit or e["size"] <= limit))),
                ]
                for entry in entries:
                    if limit and entry["size"] > limit:
                        flt["skipped"]["large"] += 1
                if skipped_text(flt):
                    rows.append(("Skipped", f"[yellow]{skipped_text(flt)}[/yellow]"))
                print_summary(f"{title} · dry run", rows)
            sys.exit(EXIT_SUCCESS)

        run_scanning(entries, cfg, opts.jobs, show, on_result)
        if single and not found and not problems and not opts.quiet and OUT_TTY and not stdout_sink:
            c.print(f"[green]✓[/green] No secrets found: {escape(shown(entries[0]['path']))}", soft_wrap=True)

    written = []
    shown_found = [dict(f, path=shown(f["path"])) for f in found]

    if report:
        save_output(report, "".join(plain_line(f) + "\n" for f in found))
        written.append(("Report", report))

    if json_file:
        doc = {
            "tool": "tosher",
            "version": VERSION,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "mode": mode or "files",
            "scanned": tally["scanned"],
            "count": len(found),
            "findings": [
                {
                    "path": f["path"], "line": f["line"] or None, "rule": f["rule"], "description": f["name"],
                    "match": f["match"], "fingerprint": f["fingerprint"],
                    **({"commit": f["commit"], "date": f["date"]} if opts.history else {}),
                }
                for f in shown_found
            ],
        }
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if json_file == "-":
            write_stdout(text)
        else:
            save_output(json_file, text)
            written.append(("JSON", json_file))

    if csv_file:
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(["path", "line", "rule", "description", "match", "fingerprint"] + (["commit", "date"] if opts.history else []))
        for f in shown_found:
            writer.writerow([f["path"], f["line"] or "", f["rule"], f["name"], f["match"], f["fingerprint"]] + ([f["commit"], f["date"]] if opts.history else []))
        if csv_file == "-":
            write_stdout(out.getvalue())
        else:
            save_output(csv_file, out.getvalue())
            written.append(("CSV", csv_file))

    print_problems(problems)

    if show:
        missed = flt["skipped"]["subdir"]
        if missed:
            c.print(f"[yellow]→[/yellow] {missed:,} subdirector{'y' if missed == 1 else 'ies'} not scanned. Use [cyan]-r[/cyan] to include them.")
        files = len({f["path"] for f in found})
        if found:
            rows = [("Findings", f"[red]{len(found):,}[/red] in {plural(files, 'file')}")]
        else:
            rows = [("Findings", "[green]0[/green]")]
        if opts.history:
            rows.append(("Scanned", f"{plural(tally['commits'], 'commit')}, {plural(tally['scanned'], 'file change')}"))
        else:
            rows.append(("Scanned", plural(tally["scanned"], "file")))
        if tally["ignored"]:
            rows.append(("Ignored", f"[yellow]{tally['ignored']:,}[/yellow]"))
        if skipped_text(flt):
            rows.append(("Skipped", f"[yellow]{skipped_text(flt)}[/yellow]"))
        rows.append(("Failed", f"[red]{len(problems):,}[/red]"))
        rows.append(("Size", human_size(tally["bytes"])))
        rows.append(("Time", f"[cyan]{human_time(time.monotonic() - start_time)}[/cyan]"))
        if found:
            counts = defaultdict(int)
            for f in found:
                counts[f["name"]] += 1
            rows.append(("Rules", ", ".join(f"{name} {n:,}" for name, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))))
        for label, value in written:
            rows.append((label, f"[dim]{escape(value)}[/dim]"))
        print_summary(title, rows)

    if found:
        sys.exit(EXIT_FAILED)
    sys.exit(EXIT_ERROR if problems else EXIT_SUCCESS)


def run_rules(args):
    if args:
        fail(f"Unknown option: {escape(args[0])}")
    if not OUT_TTY:
        write_stdout("".join(f"{r['id']}\t{r['name']}\n" for r in RULES + FILE_RULES))
        sys.exit(EXIT_SUCCESS)
    c.print("[yellow]Content rules:[/yellow]")
    for rule in RULES:
        c.print(f"  [cyan]{rule['id']:<24}[/cyan] {rule['name']}")
    c.print()
    c.print("[yellow]File name rules:[/yellow]")
    for rule in FILE_RULES:
        c.print(f"  [cyan]{rule['id']:<24}[/cyan] {rule['name']}")
    sys.exit(EXIT_SUCCESS)


def usage():
    out = Console(highlight=False)
    out.print(f"[white]tosher {VERSION}[/white] - Find secrets in files and folders before they are shared")
    out.print()
    out.print("[yellow]Usage:[/yellow] tosher \\[options] \\[files or directories...]")
    out.print("       tosher --staged  \\[options] \\[repository]")
    out.print("       tosher --history \\[options] \\[repository]")
    out.print("       tosher rules")
    out.print()
    out.print("[yellow]Commands:[/yellow]")
    out.print("  [cyan](default)[/cyan]                Scan the given files and directories")
    out.print("  [cyan]rules[/cyan]                    List the rules and their names")
    out.print()
    out.print("[yellow]What to scan:[/yellow]")
    out.print("  [cyan](default)[/cyan]                Files on disk")
    out.print("  [cyan]-g, --git[/cyan]                Only files that git tracks or would add")
    out.print("  [cyan]    --staged[/cyan]             What is staged for the next commit")
    out.print("  [cyan]    --history[/cyan]            Every commit in the repository")
    out.print()
    out.print("[yellow]Options:[/yellow]")
    out.print("  [cyan]-r, --recursive[/cyan]          Recursive search")
    out.print("  [cyan]-d, --depth N[/cyan]            Recursive search limited to N levels")
    out.print("  [cyan]-o, --output FILE[/cyan]        Write the findings to FILE")
    out.print("  [cyan]-f, --force[/cyan]              Overwrite existing output files")
    out.print("  [cyan]-t, --timestamp[/cyan]          Add timestamp to output filenames")
    out.print("  [cyan]-q, --quiet[/cyan]              Suppress per-finding output, show only summary")
    out.print("  [cyan]-j, --jobs N[/cyan]             Parallel workers (default: CPU count)")
    out.print("  [cyan]-L, --follow[/cyan]             Follow symbolic links")
    out.print("  [cyan]-A, --all[/cyan]                Include junk, dev, and binary files")
    out.print("  [cyan]    --junk[/cyan]               Include junk files (.DS_Store, ._*, Thumbs.db)")
    out.print("  [cyan]    --dev[/cyan]                Include dev directories (.git, node_modules, venv)")
    out.print("  [cyan]    --binary[/cyan]             Scan binary files too")
    out.print("  [cyan]    --ext LIST[/cyan]           Only files with these extensions (comma-separated)")
    out.print("  [cyan]    --include LIST[/cyan]       Only files matching glob patterns (comma-separated)")
    out.print("  [cyan]    --ignore LIST[/cyan]        Additional ignore patterns (comma-separated)")
    out.print("  [cyan]    --max-size SIZE[/cyan]      Skip larger files (default: 10M)")
    out.print("  [cyan]    --only LIST[/cyan]          Use only these rules (comma-separated)")
    out.print("  [cyan]    --skip LIST[/cyan]          Do not use these rules (comma-separated)")
    out.print("  [cyan]    --reveal[/cyan]             Show secrets in full instead of masked")
    out.print("  [cyan]    --no-ignore[/cyan]          Do not read .tosherignore or tosher:ignore comments")
    out.print("  [cyan]    --json FILE[/cyan]          Export findings as JSON (- for stdout)")
    out.print("  [cyan]    --csv FILE[/cyan]           Export findings as CSV (- for stdout)")
    out.print("  [cyan]    --dry-run[/cyan]            Preview without reading any files")
    out.print("  [cyan]    --version[/cyan]            Print version and exit")
    out.print("  [cyan]-h, --help[/cyan]               Show this help")
    out.print()
    out.print("[yellow]Ignoring findings:[/yellow]")
    out.print("  A line that contains [cyan]tosher:ignore[/cyan] is not reported.")
    out.print("  A [cyan].tosherignore[/cyan] file in the current or scanned directory holds one glob")
    out.print("  pattern or one finding fingerprint per line. Lines starting with # are")
    out.print("  comments. The fingerprint is the 16-character code printed with a finding.")
    out.print()
    out.print("[yellow]Exit codes:[/yellow]")
    out.print("  [cyan]0[/cyan]  Nothing found     [cyan]1[/cyan]  Secrets found     [cyan]2[/cyan]  Error")


def main():
    args = sys.argv[1:]

    if args and args[0] == "help" or "-h" in args or "--help" in args:
        usage()
        sys.exit(EXIT_SUCCESS)

    if args and args[0] in ("--version", "-V", "version"):
        print(f"tosher {VERSION}")
        sys.exit(EXIT_SUCCESS)

    if args and args[0] == "rules":
        run_rules(args[1:])
    else:
        run_scan(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        c.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(130)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(141)
