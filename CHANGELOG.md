# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.4.0] — 2026-12-02

### Changed
- Shell guardrails are declarative rules evaluated on the parsed command line (`tool_guard.shell_rules`: command,
  subcommand, flags, arguments, options, pipes) instead of regular expressions. The parser sees through wrappers
  (`sudo -u root`, `env`, `timeout`, `xargs`), `bash -c`, `$(…)`, `find -exec` and heredocs fed to a shell.
- Now caught: `git -C repo push --force`, `git push origin +main`, `kubectl -n <ns> delete/exec`,
  `docker container prune`. No longer flagged: words inside search patterns, scripts or heredocs written to a file
  (`grep "sudo" README.md`), and `curl … | python3 -c '…'` (a data read, not a downloaded script).
- The policy is rejected when a rule has an unknown field, since a typo would silently disable a condition.
- SQL: subcommands (`kubectl delete`, `helm delete`), the Unix `truncate` command and commit messages
  ("delete old logs", "grant access to bob") are no longer denied as destructive SQL.
- Core synced at 1f79eb8.

## [0.3.0] — 2026-12-02

### Changed
- SQL guardrails parse statements with sqlglot (bundled in `lib/_vendor`, pure Python, MIT) instead of matching
  regular expressions. Destructive SQL is now caught in heredocs, inline code, multi-statement lines and despite
  comments between keywords; personal-data tables are found inside CTEs and quoted identifiers. Prose such as
  commit messages is no longer mistaken for SQL. Rules are declarative (`tool_guard.sql_rules`).
- C3 markers are declared as folder names and file tags (`tool_guard.c3_markers`), case-insensitive, and shared
  by the hooks and the scan skill.
- Core synced at 4ab3923.

### Added
- The policy is validated on every load: a missing protection, a malformed rule or an invalid regex denies every
  action (fail-closed), with the faulty entry named in the reason.

### Fixed
- `/ai-governance:status` counts the SQL rules again.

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
