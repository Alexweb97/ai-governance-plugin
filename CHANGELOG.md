# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.1] — 2026-11-26

### Fixed
- Credentials with a prefixed name (`ADMIN_PASSWORD=`, `VENDOR_API_KEY=`, `APP_SECRET=`) or a trailing `_KEY`
  (`DJANGO_SECRET_KEY=`) are now caught in prompts; they were missed before. Core synced at a2308d2.

## [0.2.0] — 2026-11-26

### Added
- Refusal and warning messages in English by default; French available with `CLAUDE_GOV_LANG=fr`.
- README section mapping the plugin's controls to GDPR and EU AI Act obligations.

### Changed
- Repository scan: catches prefixed credentials (`DB_PASSWORD = "…"`) and no longer reports code references
  (`token = fetch()`, `{VAR}`, `os.environ`) as hard-coded credentials.
- Core synced with ai-governance.

## [0.1.0] — 2026-11-26

First public release.

### Added
- Guardrails hooks (`UserPromptSubmit`, `PreToolUse`) vendored from the ai-governance core: secret files,
  dangerous and impactful shell commands, destructive SQL and personal-data tables (Bash and MCP), network and
  web exfiltration, secrets in prompts, C3 confidential areas. Fail-closed.
- Value-free audit trail (`PostToolUse`, `PostToolUseFailure`, `SessionEnd`, `ConfigChange`) in the plugin data
  directory.
- `/ai-governance:scan`: local repository scan for secrets, hard-coded credentials, secret files, personal data
  and client dictionary terms, reporting locations and types only.
- `/ai-governance:explain`: refusal explanations with compliant alternatives.
- `/ai-governance:status`: active protections and decisions of the last 24 hours.
- Self-hosted marketplace (`alexweb97`) and end-to-end tests.
