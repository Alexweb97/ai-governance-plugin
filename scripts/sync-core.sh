#!/usr/bin/env bash
# Copy the shared governance core (hooks, detection engine, default policy) from the
# ai-governance repository into lib/, and record the core commit it came from.
#
#   ./scripts/sync-core.sh ../ai-governance
#
# The core is the single source of truth: never edit lib/ by hand, fix it upstream and re-sync.
set -euo pipefail

CORE="${1:?usage: $0 <path-to-ai-governance-repo>}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LIB="$HERE/lib"

for f in hooks/common.py hooks/messages.py hooks/guard_prompt.py hooks/guard_tool.py hooks/audit.py proxy/app/pii.py policy/policy.json; do
  [[ -f "$CORE/$f" ]] || { echo "missing in core: $f" >&2; exit 1; }
done

mkdir -p "$LIB"
cp "$CORE/hooks/common.py" "$CORE/hooks/messages.py" "$CORE/hooks/guard_prompt.py" "$CORE/hooks/guard_tool.py" "$CORE/hooks/audit.py" "$LIB/"
cp "$CORE/proxy/app/pii.py" "$LIB/pii.py"
cp "$CORE/policy/policy.json" "$LIB/policy.json"

sha="$(git -C "$CORE" rev-parse --short HEAD 2>/dev/null || echo unknown)"
dirty="$(git -C "$CORE" status --porcelain -- hooks proxy/app/pii.py policy/policy.json 2>/dev/null | head -1)"
printf '%s%s\n' "$sha" "${dirty:+-dirty}" > "$LIB/CORE_VERSION"
echo "Core synced from $CORE at $(cat "$LIB/CORE_VERSION")"
