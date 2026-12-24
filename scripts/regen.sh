#!/usr/bin/env bash
#
# regen.sh — rewrite every generated file from its source:
#   docs/security-assumptions.md (its tables)  from docs/assumptions/
#   security/asvs/report.md                    from security/asvs/register.yaml
#   security/complexity.md                     from the source
#   deploy/data.json, deploy/data-demo.json    from how each build stores its data
#   the Dockerfile's run.backbar.data labels   from those two files
#   internal/server/static/label/              from the Label release in go.mod
#
# A merge conflict in a generated file, or in the tables of the assumptions
# page, is resolved by running this and then adding the files; Git's markers
# are overwritten. A conflict in the page's prose is still resolved by hand.
# CI fails when any of these files is stale.
#
# Run from anywhere:  scripts/regen.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

go run ./cmd/assumptions
go test -count=1 ./security/asvs -run '^TestReportIsCurrent$' -update >/dev/null
go run ./cmd/labelcopy
go run ./cmd/seccomplexity
go run ./cmd/dataformat
go run -tags demo ./cmd/dataformat
echo "regen: generated files are current"
