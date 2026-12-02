<p align="center">
  <img src=".claude-plugin/icon.png" width="112" alt="AI Governance">
</p>

<h1 align="center">AI Governance — Claude Code plugin</h1>

<p align="center">
  <b>Guardrails, secret detection and audit for Claude Code — installed in one command, no service to run.</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/claude-code-plugin-6366f1" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/install%20step-none-brightgreen" alt="No install step">
</p>

---

Claude Code reads your files, runs shell commands, queries databases and browses the web on your behalf. This
plugin puts **deterministic guardrails** in front of every one of those actions: secret files stay unread, destructive
commands never run, credentials pasted into a prompt never leave, and every decision is recorded in an audit trail
that contains no sensitive value.

It is the lightweight edition of **[AI Governance](https://github.com/Alexweb97/ai-governance)**, a local-first
governance stack for Claude Code that adds reversible pseudonymization, an admin console and dashboards.

## Contents

- [What it does](#what-it-does)
- [Installation](#installation)
- [Skills](#skills)
- [What is protected](#what-is-protected)
- [GDPR & EU AI Act](#gdpr--eu-ai-act)
- [Plugin or full stack?](#plugin-or-full-stack)
- [Enterprise deployment](#enterprise-deployment)
- [PII_LOCATION_f38f9564)
- [Privacy](#privacy)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## What it does

| | |
|---|---|
| 🔐 **Secret files stay closed** | `.env`, private keys, `~/.ssh`, `~/.aws`, `*.tfstate`, `credentials.json`… are denied — through `Read`, `Grep`, `Glob` **and** shell commands PII_LOCATION_dd3c33f0cat .env`, `<.env`, `cat .en?`) |
| 🧨 **Dangerous commands are stopped** | `rm -rf /`, `curl … \| sh`, `git push --force`, `chmod 777`, `dd`/`mkfs`, history wiping — denied |
| 🗄️ **Databases are protected** | `DROP`, `TRUNCATE`, `GRANT`/`REVOKE`, `DELETE`/`UPDATE` without `WHERE` — denied, in Bash and MCP database tools; queries on personal-data tables require confirmation |
| ✋ **Impactful actions need your OK** | `git push`, `terraform apply`, `kubectl apply`, `sudo`, outgoing `curl`, `env`… |
| 🕵️ **Exfiltration is blocked** | Raw network tools, encoding + sending, pastebins and webhook catchers, network commands or URLs carrying secrets or personal data |
| 💬 **Prompts are checked** | API keys, tokens, card or social security numbers pasted into a prompt are blocked before sending |
| 🔒 **Confidential areas are locked** | Folders and files marked **C3** are never readable by Claude |
| 📋 **Everything is audited** | JSONL audit trail of every decision, with types and fingerprints only — never values |
| 🧭 **Claude knows the rules** | Skills to scan a repository, explain a refusal with a compliant alternative, and show the current status |

All rules live in a single, readable policy file. Shell and SQL rules are declarative (command, subcommand, options;
SQL verb, `WHERE`) and evaluated on parsed command lines and statements, not matched as text. The hooks need nothing but `python3`: the one third-party library they
use, the SQL parser [sqlglot](https://github.com/tobymao/sqlglot) (pure Python, MIT), is bundled in the plugin.
No package to install, no network access, no service to run.

## Installation

Requires Claude Code, `python3` 3.9 or later, and a POSIX shell (Linux, macOS, or WSL on Windows).

```bash
claude plugin marketplace add Alexweb97/ai-governance-plugin
claude plugin install ai-governance@alexweb97
```

Or from inside a session:

```
/plugin install ai-governance --marketplace Alexweb97/ai-governance-plugin
```

Start a new session, then Check that the guardrails are active:

```
/ai-governance:status
```

To try it without installing, clone this repository and run `claude --plugin-dir ./ai-governance-plugin`.

## Skills

| Skill | Invoked by | What it does |
|---|---|---|
| `/ai-governance:scan [path]` | You or Claude | Local scan of a repository: recognized secrets in source files, hard-coded credentials (`DB_PASSWORD = "…"`), secret files, personal data in fixtures and logs, client names from your dictionary. Reports **locations and types only**, never the values. Confidential (C3) paths are skipped |
| `/ai-governance:explain` | Claude, after a refusal | Explains why an action was denied or paused and carries out the compliant alternative (for example `pdftotext` instead of reading a PDF, a targeted `WHERE` instead of a mass `DELETE`) — without trying to bypass the rule |
| `/ai-governance:status` | You | Active protections, policy in use, dictionary size, and what was denied or paused in the last 24 hours |

## What is protected

| Area | Rule | Decision |
|---|---|---|
| Files | `.env*` (except templates), `*.pem`, `*.key`, `*.p12`, `id_rsa*`, `~/.ssh`, `~/.aws`, `~/.azure`, `~/.kube/config`, `.netrc`, `.pgpass`, `secrets/`, `*.tfstate`, `credentials.json` | deny |
| Files | PDFs and images read directly (use `pdftotext`) | deny |
| Shell | Recursive deletion of `/` or `~`, `curl \| sh`, raw network tools, `git push --force`, `chmod 777`, disk-level writes, encoding + network send, trace wiping | deny |
| Shell | `git push`, `terraform apply/destroy`, `kubectl apply/delete`, `docker rm/prune`, `dbt … --target prod`, outgoing `curl`/`wget`, `scp`/`rsync`, `env`/`printenv`, `sudo` | ask |
| SQL (Bash + MCP) | `DROP`, `TRUNCATE`, `GRANT`/`REVOKE`, `ALTER USER/ROLE`, `DELETE`/`UPDATE` without `WHERE` — parsed, so also in heredocs, inline code, CTEs and multi-statement lines | deny |
| SQL (Bash + MCP) | Queries on tables holding personal data (`customers`, `employees`, `patients`…) | ask |
| Network | Command carrying a secret / personal data | deny / ask |
| Web | `WebFetch` to pastebins, webhook catchers, tunnels, or a URL containing personal data | deny |
| Code | `Write`/`Edit` containing an API key | ask |
| Prompt | Secrets, card numbers, social security numbers | Block |
| Prompt | Other personal data (email, phone, IBAN…) | Warning |
| C3 | Folders named `_confidentiel`, files named `*.confidentiel.*`, declared paths, and recursive searches over their parents | deny |

Commands are parsed rather than matched, so `git commit -m "fix nc"` does not trigger the raw-network rule while
`sudo -u root …` or `git -C repo push --force` are still seen; SQL is parsed too, so `git commit -m "update the docs"` is not mistaken for an `UPDATE`.
If a hook crashes, or the policy cannot be read or is invalid (a protection missing, a malformed rule or regex),
the action is **denied** (fail-closed) and the reason names the faulty entry.

## GDPR & EU AI Act

This plugin gives EU teams technical controls that support their GDPR and AI Act obligations when an AI agent
works on their code and data. It does not make an organization compliant on its own.

| Obligation | What the plugin does |
|---|---|
| **Data minimisation** (GDPR Art. 5(1)(c)) | Secret files and personal-data tables stay out of the conversation unless you approve; secrets, card and social security numbers pasted into a prompt are blocked before sending |
| **Security of processing** (GDPR Art. 32) | Credentials are never read, exfiltration channels are blocked, the guardrails fail closed |
| **Data protection by design and by default** (GDPR Art. 25) | Protection is active as soon as the plugin is installed, without configuration |
| **Accountability** (GDPR Art. 5(2)) | Audit trail of every decision, with types and fingerprints only — the log itself holds no personal data |
| **Human oversight** (AI Act principle, Art. 14) | Impactful actions (`git push`, `terraform apply`, production deployments, queries on personal data) wait for explicit human approval |
| **Record-keeping** (AI Act principle, Art. 12 and 26(6)) | Timestamped, structured JSONL log of prompts (fingerprint only), tool calls and decisions, ready for your log pipeline |
| **AI literacy** (AI Act Art. 4) | `/ai-governance:explain` tells users *why* an action is unsafe and what the compliant alternative is |

What the plugin does **not** do: it does not pseudonymize content that Claude is allowed to read (source code, logs,
query results), so that content reaches the model provider as is. If you need GDPR **pseudonymization** (Art. 4(5)),
or to keep confidential data within the EU with a trusted model, use the
[full AI Governance stack](https://github.com/Alexweb97/ai-governance#gdpr--eu-ai-act).

> **Not legal advice.** A legal basis, a record of processing activities, a data processing agreement with your model
> provider and, where required, a DPIA remain your organization's responsibility.

## Plugin or full stack?

| | Plugin (this repository) | [Full stack](https://github.com/Alexweb97/ai-governance) |
|---|---|---|
| Install | One command | `install.sh`, Docker Compose |
| Guardrails, audit, C3 lock | ✅ | ✅ |
| Repository scan, refusal explanations | ✅ | ✅ (admin console) |
| Reversible **pseudonymization** of everything sent to the model (secrets, personal data, client names, amounts) | — | ✅ |
| Trusted provider for C3 content (local model, GPT, Gemini, Mistral… via LiteLLM) | — | ✅ |
| Admin console, client dictionary UI, Grafana dashboards | — | ✅ |
| Enforced for all users, cannot be disabled | With managed settings | ✅ (managed settings) |

The plugin **blocks** what must not be touched; the full stack also **masks** what Claude legitimately reads. If
you need data that Claude reads to be pseudonymized before it reaches the model, use the full stack. The plugin
detects the full stack's proxy and reports it in `/ai-governance:status`. Do not install both on the same machine:
the full stack already runs the same hooks, which would then run twice.

## Enterprise deployment

A plugin installed by a user can be disabled by that user. To enforce it for a team, declare the marketplace
and force-enable the plugin in [managed settings](https://code.claude.com/docs/en/settings):

```json
{
  "extraKnownMarketplaces": {
    "alexweb97": { "source": { "source": "github", "repo": "Alexweb97/ai-governance-plugin" } }
  },
  "enabledPlugins": { "ai-governance@alexweb97": true }
}
```

Hooks from plugins force-enabled this way keep running even when managed settings set `allowManagedHooksOnly`.
Pin a version or a commit for production rollouts, and review changes before updating.

## Configuration

The plugin works without configuration. To adapt it, set these environment variables before starting Claude Code:

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_GOV_POLICY` | `lib/policy.json` in the plugin | PII_PERSON_908d10fc file. Copy the shipped one, edit it, point this variable to it |
| `CLAUDE_GOV_AUDIT_LOG` | `audit.jsonl` in the plugin data directory | Audit trail location (e.g. a path collected by your log shipper) |
| `CLAUDE_GOV_LANG` | `en` | Language of refusal messages: `en` or `fr` |
| `CLAUDE_GOV_CONFIG_DIR` | `~/.config/claude-governance` | Client dictionary (`terms.json`), declared C3 paths (`c3-paths.json`), settings overrides. Shared with the full stack; Claude is denied access to it |

The client dictionary format is a JSON object of lists, for example `{"CLIENT": ["ACME Corp", "ACME"], "PROJET": ["Project Falcon"]}`.
`/ai-governance:scan` reports where these names appear.

## Privacy

- Everything runs locally. The plugin makes no network request, except an optional health check to a local
  ai-governance proxy on `localhost` in `/ai-governance:status`.
- The audit trail records the tool, the decision, the rule and a masked summary such as `PII_LOCATION_98efd0f1 [EMAIL]`), never the
  sensitive values. Prompt text is not logged, only a truncated SHA-256 fingerprint.
- `/ai-governance:scan` never opens secret files and never prints flagged values.

## Limitations

- **Guardrails, not masking.** Without the full stack, content that Claude is *allowed* to read (source code, logs,
  query results) reaches the model as is. Secrets in source files are reported by `/ai-governance:scan`, not masked.
- **Pattern-based.** Rules are regular expressions with path resolution. They stop mistakes and unintended
  agent behavior; a program determined to build paths dynamically can evade them. Treat the plugin as one layer
  of defense, not a sandbox.
- **Detection tuned for French formats** (phone numbers, IBAN, NIR, SIRET) in addition to universal ones (email,
  cards, API keys). Add your own patterns in the policy file.
- **POSIX only.** Hooks run through `sh`; on Windows, use WSL.

## Development

```bash
git clone https://github.com/Alexweb97/ai-governance-plugin && cd ai-governance-plugin
claude plugin validate --strict .
python3 -m pytest -q tests          # pip install pytest
claude --plugin-dir .                # try it in a session
```

The guardrail engine in `lib/` is **vendored** from the [ai-governance](https://github.com/Alexweb97/ai-governance)
core, which is the single source of truth and has its own test suite. Do not edit `lib/` by hand: fix the core,
then run `./scripts/sync-core.sh ../ai-governance`. The synced commit is recorded in `lib/CORE_VERSION`. The script also
bundles the hooks' pinned dependencies (`lib/requirements.txt`) into `lib/_vendor`; it needs `pip` and network access.

```
ai-governance-plugin/
├── .claude-plugin/        plugin.json, marketplace.json, icon
├── hooks/hooks.json       hook wiring (UserPromptSubmit, PreToolUse, PII_PERSON_b434d52b, SessionEnd, ConfigChange)
├── bin/gov-hook           launcher: plugin defaults, fail-closed if python3 is missing
├── lib/                   vendored core: guard_tool, guard_prompt, sql_guard, audit, detection engine, policy.json
├── lib/_vendor/           bundled dependencies (sqlglot), pinned in lib/requirements.txt
├── skills/                scan, explain, status
├── scripts/sync-core.sh   re-sync lib/ from the core repository
└── tests/                 end-to-end tests of hooks and skills
```

## Roadmap

- `userConfig` options at install time (audit path, decision for personal-data tables)
- PII_PERSON_908d10fc presets (strict, standard, permissive)
- Submission to Anthropic's plugin directory

## Contributing

Issues and pull requests are welcome — for guardrail rules, please open them on the
[core repository](https://github.com/Alexweb97/ai-governance). Never include real secrets, client data or personal
information in issues, commits or test fixtures. To report a security issue, open a private security advisory.

## License

Copyright © 2026 Alexweb97. Licensed under the [Apache License, Version 2.0](LICENSE).
