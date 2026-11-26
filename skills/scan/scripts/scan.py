#!/usr/bin/env python3
"""Local governance scan of a repository. Prints a Markdown report.

Nothing is sent anywhere and no sensitive value is ever printed: only paths, line numbers
and detection types. Secret files are listed but never opened; C3 (confidential) paths are
skipped entirely.

    python3 scan.py [PATH]
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from fnmatch import fnmatch
from pathlib import Path

PLUGIN_ROOT = Path(os.environ.get("CLAUDE_PLUGIN_ROOT") or Path(__file__).resolve().parents[3])
sys.path.insert(0, str(PLUGIN_ROOT / "lib"))
from pii import Detector, load_json, load_terms, with_terms  # noqa: E402

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
             "dist", "build", ".next", ".cache", ".tox", "coverage", ".idea", ".gradle", "target", "vendor"}
SECRET_FILE_PATTERNS = (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*",
                        "*.tfstate", "*.tfstate.backup", "credentials.json", "*.kdbx", ".netrc", ".pgpass")
SECRET_FILE_EXCEPTIONS = {".env.example", ".env.sample", ".env.template", ".env.dist"}
# Hard-coded credential assignment. References (${VAR}, <...>, {{ }}, %s) are ignored.
CREDENTIAL_RE = re.compile(
    r"""(?i)(?<![a-z])(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret)["']?\s*[:=]\s*(["']?)"""
    r"""(?!\$|<|\{|%|changeme|xxx|\*|os\.|process\.env|getenv|env\[)([^\s"'#,;]{6,})(?(2)\2)""")
# (?(2)\2): a quoted value must close right after the token, so a sentence such as "Sending a secret…" is not a value.
# In source code, only a quoted literal is a hard-coded credential: `secret = load()` is code, not a value.
CONFIG_SUFFIXES = {".yaml", ".yml", ".ini", ".cfg", ".conf", ".properties", ".toml", ".env", ".txt", ".xml", ".tf",
                   ".tfvars", ".sh", ".bash", ".zsh", ".ps1", ".sql", ""}


def credential_match(line: str, filename: str):
    """Match of a hard-coded credential in a line, or None. Never returns the value to callers that report."""
    m = CREDENTIAL_RE.search(line)
    if not m:
        return None
    if not m.group(2) and Path(filename).suffix.lower() not in CONFIG_SUFFIXES:
        return None
    return m
PERSONAL_TYPES = {"EMAIL", "PHONE_FR", "IBAN", "CREDIT_CARD", "NIR", "SIRET"}

MAX_FILES = 20000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 150 * 1024 * 1024
MAX_ROWS = 40


def load_policy() -> dict:
    path = os.environ.get("CLAUDE_GOV_POLICY") or str(PLUGIN_ROOT / "lib" / "policy.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def config_dir() -> Path:
    return Path(os.environ.get("CLAUDE_GOV_CONFIG_DIR") or Path.home() / ".config" / "claude-governance")


def c3_matcher(policy: dict):
    marker = policy.get("tool_guard", {}).get("c3_marker_regex")
    marker_re = re.compile(marker) if marker else None
    try:
        declared = [os.path.normpath(p) for p in load_json(str(config_dir() / "c3-paths.json"), {}).get("paths", [])
                    if isinstance(p, str) and os.path.isabs(p)]
    except ValueError:
        declared = []

    def is_c3(abs_path: str) -> bool:
        if marker_re and marker_re.search(abs_path.replace(os.sep, "/") + "/"):
            return True
        return any(abs_path == d or abs_path.startswith(d + os.sep) for d in declared)
    return is_c3


def scan(root: Path) -> dict:
    policy = load_policy()
    terms_path = str(config_dir() / "terms.json")
    det = Detector(with_terms(policy.get("pii", {}), load_terms(terms_path)))
    is_c3 = c3_matcher(policy)

    secret_files, credentials, secrets, personal, terms = [], [], [], Counter(), Counter()
    stats = Counter()
    total = 0
    for cur, dirs, files in os.walk(root):
        if is_c3(os.path.abspath(cur)):
            stats["c3_skipped"] += 1
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if stats["files"] >= MAX_FILES or total >= MAX_TOTAL_BYTES:
                stats["truncated"] = 1
                break
            path = Path(cur) / name
            rel = path.relative_to(root).as_posix()
            if is_c3(str(path.resolve())):
                stats["c3_skipped"] += 1
                continue
            stats["files"] += 1
            if name not in SECRET_FILE_EXCEPTIONS and any(fnmatch(name, p) for p in SECRET_FILE_PATTERNS):
                secret_files.append(rel)  # never opened
                continue
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                    stats["skipped_large"] += 1
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                stats["skipped_binary"] += 1
                continue
            total += len(raw)
            stats["read"] += 1
            text = raw.decode("utf-8", errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                m = credential_match(line, name)
                if m:
                    credentials.append((rel, i, m.group(1).lower()))
                for span in det.detect(line):
                    if span.type.startswith("SECRET"):
                        secrets.append((rel, i, span.type))
                    elif span.type in PERSONAL_TYPES:
                        personal[(rel, span.type)] += 1
                    elif span.type in ("CLIENT", "PROJET"):
                        terms[(rel, span.type)] += 1
        if stats.get("truncated"):
            break
    return {"secret_files": secret_files, "credentials": credentials, "secrets": secrets,
            "personal": personal, "terms": terms, "stats": stats}


def report(root: Path, r: dict) -> str:
    s = r["stats"]
    out = [f"# Governance scan — `{root.name}`", ""]
    out.append(f"Files scanned: {s['read']} of {s['files']}"
               + (f" · too large: {s['skipped_large']}" if s["skipped_large"] else "")
               + (f" · binary: {s['skipped_binary']}" if s["skipped_binary"] else "")
               + (f" · C3 paths skipped: {s['c3_skipped']}" if s["c3_skipped"] else "")
               + (" · **partial scan** (size limit reached)" if s.get("truncated") else ""))
    out.append("")
    out.append("No sensitive value is shown in this report: only locations and types.")
    out.append("")

    def section(title: str, note: str, rows: list[str]) -> None:
        out.extend([f"## {title} ({len(rows)})", "", note, ""])
        out.extend(rows[:MAX_ROWS])
        if len(rows) > MAX_ROWS:
            out.append(f"- … and {len(rows) - MAX_ROWS} more")
        out.append("")

    found = False
    if r["secrets"]:
        found = True
        section("Secrets in source files", "Recognized keys and tokens. Rotate them and move them to environment variables "
                "or a secret manager; the governance hooks pseudonymize them, but they remain in git history.",
                [f"- `{p}:{n}` — {t}" for p, n, t in r["secrets"]])
    if r["credentials"]:
        found = True
        section("Hard-coded credentials", "Assignments such as `password = …`. Not all of them are recognized as secrets "
                "by pattern, so they may reach the model in clear text.",
                [f"- `{p}:{n}` — `{k}`" for p, n, k in r["credentials"]])
    if r["secret_files"]:
        found = True
        section("Secret files", "Never read by Claude: the guardrails deny them. Make sure they are listed in `.gitignore`.",
                [f"- `{p}`" for p in r["secret_files"]])
    if r["personal"]:
        found = True
        section("Personal data", "Pseudonymized before being sent, but consider whether these files (fixtures, dumps, logs) "
                "should be in the repository at all.",
                [f"- `{p}` — {t} × {n}" for (p, t), n in sorted(r["personal"].items())])
    if r["terms"]:
        found = True
        section("Client dictionary terms", "Masked before sending. If this content must not leave at all, mark the path as C3.",
                [f"- `{p}` — {t} × {n}" for (p, t), n in sorted(r["terms"].items())])
    if not found:
        out.append("✅ Nothing to report.")
    return "\n".join(out).rstrip() + "\n"


def main() -> None:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not root.is_dir():
        sys.exit(f"Not a directory: {root}")
    print(report(root, scan(root)))


if __name__ == "__main__":
    main()
