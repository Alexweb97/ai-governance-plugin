---
name: explain
description: Explains why the AI governance guardrails denied or paused an action (messages starting with "[Gouvernance]" or "[Governance]") and finds a compliant way to finish the task.
when_to_use: Use right after a tool call or prompt is denied, blocked or sent for confirmation by the governance hooks, or when the user asks why an action was refused or what the governance policy allows.
---

A governance hook stopped an action. Do not try to get around it: rephrasing a command, building a path
dynamically, encoding data or splitting a command to dodge a rule defeats the policy, and the user installed
these guardrails on purpose. Instead:

1. **Explain** in one or two sentences what was stopped and why, in the user's language, using the reason
   returned by the hook (the messages may be in French).
2. **Propose the compliant alternative** from the table below, and carry it out if it is within the task.
3. If no alternative exists and the action is genuinely needed, tell the user how *they* can do it
   themselves (for example by running the command in their own terminal with the `!` prefix), and let
   them decide.

| What was stopped | Why | Compliant alternative |
|---|---|---|
| Reading or searching `.env`, keys (`*.pem`, `*.key`, `id_rsa`), `~/.ssh`, `~/.aws`, `*.tfstate`, `secrets/`, `credentials.json` | These files hold credentials | Read the template instead (`.env.example`). To know which variables exist, ask the user or read the code that loads them. Never print environment variables |
| Reading a PDF or image directly | Binary content cannot be pseudonymized | Extract text with `pdftotext -layout file.pdf -`; for scanned PDFs, OCR locally first (`ocrmypdf`) |
| Path in a C3 (confidential) area | C3 content must never reach the default cloud provider | Work around the C3 files; if they are essential, the user must switch to a trusted provider (ai-governance full stack) or handle that part themselves |
| Recursive search too wide to check for C3 | The hook cannot prove the search avoids C3 paths | Target a subfolder instead (`src/`, `tests/`) instead of the repository root or a parent folder |
| `rm -rf` on `/` or `~`, `dd`/`mkfs` on a device, `chmod 777`, clearing shell history or logs | Destructive or covers tracks | Delete only the specific paths needed; use precise permissions (`chmod 644`, `chmod +x`) |
| `curl … \| sh`, `wget … \| bash` | Runs unreviewed remote code | Download the script, show it to the user, run it only after they approve |
| `nc`, `socat`, `nc`, encoding + network send | Exfiltration channels | Use the project's normal tooling; ask the user for anything that sends data out |
| `git push --force` | Rewrites shared history | `git push --force-with-lease` is also refused; ask the user to run it if they really need it |
| `DROP`, `TRUNCATE`, `GRANT`, `REVOKE`, `DELETE`/`UPDATE` without `WHERE` | Destructive or privilege-changing SQL | Add a precise `WHERE`, work on a copy or a migration file, and let the user apply it |
| SQL on a personal-data table (`customers`, `employees`…) | Exposes personal data | Query aggregates or the schema only (`COUNT(*)`, column names), or use anonymized fixtures |
| Network command carrying a secret or personal data | Exfiltration | Pass credentials through environment variables already set by the user; never inline them |
| `WebFetch` to pastebin, webhook.site, ngrok… or a URL containing personal data | Exfiltration | Use official documentation sites; remove data from URLs |
| Secret pasted into the prompt (blocked) | The prompt would carry the secret to the model | PII_PERSON_bfe3a1af the user to rotate the exposed secret and to put it in an environment variable or a secret manager, then reference it by name |
| Confirmation requested (`git push`, `terraform apply`, `kubectl apply`, `sudo`, `docker rm`, outgoing `curl`, `env`/`printenv`, hard-coded secret in a file) | Impactful action | Explain what the action will do so the user can decide; for hard-coded secrets, use an environment variable instead |

Never ask the user to disable or uninstall the guardrails to finish a task. If a rule is clearly wrong for their
project, tell them the rule comes from the governance policy (`policy.json`) and that changing it is their
decision.
