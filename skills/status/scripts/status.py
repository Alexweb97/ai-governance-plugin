#!/usr/bin/env python3
"""Governance status: what is active, and what the guardrails did recently. Prints Markdown.

Reads only the plugin's own files, the governance config directory metadata and the audit trail,
which never contains sensitive values.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(os.environ.get("CLAUDE_PLUGIN_ROOT") or Path(__file__).resolve().parents[3])
STATE = Path(os.environ.get("CLAUDE_PLUGIN_" + "DATA") or Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "ai-governance")
POLICY = Path(os.environ.get("CLAUDE_GOV_POLICY") or ROOT / "lib" / "policy.json")
AUDIT = Path(os.environ.get("CLAUDE_GOV_AUDIT_LOG") or STATE / "audit.jsonl")
CONFIG = Path(os.environ.get("CLAUDE_GOV_CONFIG_DIR") or Path.home() / ".config" / "claude-governance")
PROXY = os.environ.get("ANTHROPIC_BASE_URL", "")


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def proxy_health() -> str:
    if not PROXY.startswith(("http://127.0.0.1", "http://localhost")):
        return "not configured"
    try:
        with urllib.request.urlopen(PROXY.rstrip("/") + "/healthz", timeout=3) as r:
            return "active" if r.status == 200 else f"degraded (HTTP {r.status})"
    except Exception:
        return "unreachable"


def recent_decisions(hours: int = 24) -> tuple[Counter, int]:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    counts, total = Counter(), 0
    try:
        lines = AUDIT.read_text(encoding="utf-8").splitlines()[-5000:]
    except OSError:
        return counts, 0
    for line in lines:
        try:
            rec = json.loads(line)
            ts = datetime.fromisoformat(rec["ts"])
        except (ValueError, KeyError):
            continue
        if ts < since:
            continue
        total += 1
        d = rec.get("decision")
        if d in ("deny", "ask", "block", "warn"):
            counts[(d, rec.get("rule") or "")] += 1
    return counts, total


def main() -> None:
    manifest = read_json(ROOT / ".claude-plugin" / "plugin.json", {})
    policy = read_json(POLICY, None)
    core = (ROOT / "lib" / "CORE_VERSION")
    tg = (policy or {}).get("tool_guard", {})
    shell = tg.get("shell_rules", [])
    deny = sum(r.get("decision", "deny") == "deny" for r in shell) + len(tg.get("bash_deny", []))
    ask = sum(r.get("decision") == "ask" for r in shell) + len(tg.get("bash_ask", []))
    terms = read_json(CONFIG / "terms.json", {})
    n_terms = sum(len(v) for k, v in terms.items() if isinstance(v, list) and not k.startswith("_")) if isinstance(terms, dict) else 0
    c3 = read_json(CONFIG / "c3-paths.json", {}).get("paths", []) if (CONFIG / "c3-paths.json").exists() else []
    proxy = proxy_health()

    out = ["# AI Governance — status", ""]
    out.append(f"- **Plugin**: {manifest.get('name', 'ai-governance')} {manifest.get('version', '')}"
               f" (core {core.read_text().strip() if core.exists() else 'unknown'}) · Python {sys.version.split()[0]}")
    if policy is None:
        out.append(f"- **Policy**: ⚠️ unreadable at `{POLICY}` — guardrails fail closed")
    else:
        out.append(f"- **Policy**: `{POLICY}` · fail mode: {policy.get('hooks', {}).get('fail_mode', 'closed')}")
        out.append(f"- **Guardrails**: {len(tg.get('sensitive_paths', []))} sensitive path patterns · "
                   f"{deny} denied and {ask} confirmed command rules · "
                   f"{len(tg.get('sql_rules', [])) + len(tg.get('sql_deny', []))} SQL rules · {len(tg.get('web_deny_domains', []))} blocked web domains")
    out.append(f"- **Client dictionary**: {n_terms} term(s) · **Declared C3 paths**: {len(c3)}")
    if proxy == "active":
        out.append("- **Pseudonymization**: ✅ active (ai-governance proxy)")
    else:
        out.append(f"- **Pseudonymization**: off — proxy {proxy}. Secrets in files and command output are "
                   "not masked before reaching the model; install the ai-governance full stack for that.")
    out.append(f"- **Audit trail**: `{AUDIT}`")
    out.append("")

    counts, total = recent_decisions()
    out.append(f"## Last 24 hours — {total} event(s) recorded")
    out.append("")
    if not counts:
        out.append("No action was denied, blocked or sent for confirmation.")
    else:
        out.append("| Decision | Rule | Count |")
        out.append("|---|---|---:|")
        for (d, rule), n in counts.most_common(20):
            out.append(f"| {d} | {rule or '—'} | {n} |")
    print("\n".join(out))


if __name__ == "__main__":
    main()
