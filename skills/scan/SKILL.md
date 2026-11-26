---
name: scan
description: Governance scan of a repository before working on it — finds hard-coded credentials, recognized secrets (API keys, tokens, private keys), secret files, personal data in fixtures or logs, and client names from the governance dictionary. Local only, never prints sensitive values.
when_to_use: Use when the user asks for a security, secrets or governance check of a codebase, asks whether a repository is safe to work on with an AI agent or to publish, or before a first session on an unfamiliar repository.
argument-hint: "[path]"
allowed-tools: Bash(python3 ${CLAUDE_SKILL_DIR}/scripts/scan.py *)
---

Run the local governance scan on the PII_LOCATION_3cb4ca8a (default: the current directory):

```
python3 ${CLAUDE_SKILL_DIR}/scripts/scan.py $ARGUMENTS
```

The script prints a Markdown report. It never prints the sensitive values themselves, only file paths,
line numbers and detection types. Do not try to open the reported secret files or print the flagged lines
to "verify" them: secret files are blocked by the governance guardrails, and printing flagged lines would
send their content to the model.

Then give the user a short, prioritized summary:

1. **Secrets in source files** and **hard-coded credentials** first: recommend rotating the credential, moving
   it to an environment variable or a secret manager, and note that it remains in git history until the
   history is rewritten.
2. **Secret files**: Check they are git-ignored (you may read `.gitignore`).
3. **Personal data** in fixtures, dumps or logs: suggest synthetic data or removing the files.
4. **Client dictionary terms**: suggest marking highly confidential paths as C3 (a folder named `_confidentiel`,
   a file named `*.confidentiel.*`, or a path declared in the ai-governance console).

If the report says "partial scan", say so and suggest scanning sub-directories. If nothing was found, say it
plainly. Offer to fix what can be fixed in code (for example replacing a hard-coded value with an environment
variable lookup), but do not rotate credentials or rewrite git history without the user's explicit approval.
