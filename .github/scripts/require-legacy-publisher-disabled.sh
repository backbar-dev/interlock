#!/usr/bin/env bash
# The legacy publisher (uppertoe/vps-scaffold-auth workflow 286302686) must be # retired-term-ok
# disabled_manually. Ask with the job's own token (GH_TOKEN), because
# unauthenticated calls are rate-limited on shared runners. Each call is given
# 30 seconds. Only HTTP 403 and 429 are retried; a stalled call (exit 124) and
# every other error refuse at once.
set -euo pipefail

err="${RUNNER_TEMP:?}/legacy-workflow.stderr"
legacy=
for attempt in 1 2 3; do
  status=0
  legacy=$(timeout 30 gh api repos/uppertoe/vps-scaffold-auth/actions/workflows/286302686 2>"$err") || status=$? # retired-term-ok
  if [[ "$status" = 0 ]]; then
    break
  fi
  retry=0
  if [[ "$status" != 124 ]] && grep -qE 'HTTP (403|429)' "$err"; then
    retry=1
  fi
  if [[ "$retry" = 0 || "$attempt" = 3 ]]; then
    echo "::error::The legacy workflow query was refused (exit $status): $(cat "$err")"
    exit 1
  fi
  sleep $((attempt * 10))
done
if ! jq -e '.id == 286302686 and .state == "disabled_manually"' <<< "$legacy" > /dev/null; then
  echo "::error::The legacy workflow is not disabled_manually. Received: $(jq -c '{id, state}' <<< "$legacy" 2>&1 || echo "$legacy")"
  exit 1
fi
