#!/usr/bin/env bash
#
# test-named.sh ARGS... — run go test ARGS, and fail when -run or -fuzz names
# no test. go test itself passes then, so a step that names a test which has
# since been renamed would check nothing.
#
#   scripts/test-named.sh -count=1 -run '^TestConformanceInterlock$' ./internal/server

set -euo pipefail
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
go test "$@" 2>&1 | tee "$out"
if grep -E 'no tests to run|no fuzz tests to fuzz|\[no test files\]' "$out" > /dev/null; then
	echo "test-named: no test matched: go test $*" >&2
	exit 1
fi
