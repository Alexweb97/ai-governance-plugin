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

for f in hooks/common.py hooks/messages.py hooks/guard_prompt.py hooks/guard_tool.py hooks/sql_guard.py hooks/shell_guard.py hooks/audit.py hooks/requirements.txt proxy/app/pii.py policy/policy.json; do
  [[ -f "$CORE/$f" ]] || { echo "missing in core: $f" >&2; exit 1; }
done

mkdir -p "$LIB"
cp "$CORE/hooks/common.py" "$CORE/hooks/messages.py" "$CORE/hooks/guard_prompt.py" "$CORE/hooks/guard_tool.py" "$CORE/hooks/sql_guard.py" "$CORE/hooks/shell_guard.py" "$CORE/hooks/audit.py" "$LIB/"
cp "$CORE/proxy/app/pii.py" "$LIB/pii.py"
cp "$CORE/policy/policy.json" "$LIB/policy.json"

# Third-party Python dependencies of the hooks (pure Python, pinned in the core's hooks/requirements.txt),
# bundled in lib/_vendor: the plugin is installed from git, with no install step and no network at run time.
cp "$CORE/hooks/requirements.txt" "$LIB/requirements.txt"
rm -rf "$LIB/_vendor"
python3 -m pip install --quiet --disable-pip-version-check --no-deps --no-compile \
  --target "$LIB/_vendor" -r "$LIB/requirements.txt"
find "$LIB/_vendor" -name "__pycache__" -prune -exec rm -rf {} +

sha="$(git -C "$CORE" rev-parse --short HEAD 2>/dev/null || echo unknown)"
dirty="$(git -C "$CORE" status --porcelain -- hooks proxy/app/pii.py policy/policy.json 2>/dev/null | head -1)"
printf '%s%s\n' "$sha" "${dirty:+-dirty}" > "$LIB/CORE_VERSION"
echo "Core synced from $CORE at $(cat "$LIB/CORE_VERSION")"
