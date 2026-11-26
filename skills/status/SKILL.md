---
name: status
description: Shows which AI governance protections are active (guardrails, policy, dictionary, pseudonymization proxy) and what the guardrails denied or paused in the last 24 hours.
disable-model-invocation: true
allowed-tools: Bash(python3 ${CLAUDE_SKILL_DIR}/scripts/status.py)
---

## Governance status
!`python3 ${CLAUDE_SKILL_DIR}/scripts/status.py || true`

Present this status to the user as is, in their language, then add at most three short remarks:
anything unreadable or disabled first, then notable denials (a rule that fired many times may mean the
user needs a compliant workflow — offer the `/ai-governance:explain` guidance), then whether pseudonymization
is active.
