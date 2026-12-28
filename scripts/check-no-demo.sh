#!/usr/bin/env bash
#
# check-no-demo.sh — build the standard gateway unstripped and fail if its
# symbol table names any demonstration code: the internal/demo package, its
# mail transport, the server's demonstration sign-in or the store's
# demonstration accounts. CI runs this; the image itself is
# built stripped, so the check is made on a binary built the same way but
# with its symbols kept.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$out/auth" .
syms="$(go tool nm "$out/auth")"
if [ "$(printf '%s\n' "$syms" | wc -l)" -lt 1000 ]; then
	echo "check-no-demo: the symbol table looks empty; the check proves nothing" >&2
	exit 1
fi
# The demonstration's own names: a match is demonstration code in the
# standard binary.
demo_names='internal/demo|(New|\*)Mailbox|demoSignIn|demoBegin|demoSend|demoVerifyCode|demoFillCode|SetDemoAccountRoles|handleDemo|StartDemo|demoRedirect|demoIssueWriter|demoVerify|demoAccountFor\.|[Cc]apture(Sender|Transport)|demoMarker'
if printf '%s\n' "$syms" | grep -E "$demo_names" | grep -vE 'store\.(hasDemoMarker|checkDemoMarker)' ; then
	echo "check-no-demo: the standard binary holds demonstration code (above)" >&2
	exit 1
fi
# The check must be able to fail: the demonstration build does hold it.
CGO_ENABLED=0 go build -trimpath -tags demo -o "$out/auth-demo" .
demosyms="$(go tool nm "$out/auth-demo")"
for name in 'internal/demo' 'Mailbox' 'demoBegin' 'demoSend' 'demoVerifyCode' 'demoFillCode' 'demoRedirect' 'demoIssueWriter' 'SetDemoAccountRoles' 'handleDemo'; do
	if ! printf '%s\n' "$demosyms" | grep -F "$name" >/dev/null; then
		echo "check-no-demo: the demonstration binary shows no $name symbol, so the check cannot see one" >&2
		exit 1
	fi
done
echo "check-no-demo: the standard binary holds no demonstration code"
