# Working in Interlock

Use the [Backbar engineering handbook](https://github.com/backbar-dev/engineering) for shared practices. If available, run `backbar guide interlock`. Follow this repository’s checks and release rules.

This repository is the sign-in gateway, called Interlock. The
[Backbar charter](https://github.com/backbar-dev/machine/blob/main/docs/charter.md)
sets out the principles that every change keeps, and says which changes an
agent decides alone, which need an independent review and which need the
owner's approval. [Writing for Backbar](https://github.com/backbar-dev/machine/blob/main/docs/writing.md)
says how every document, rule and message is worded. Read it before writing
prose that a person will read. The [README](README.md) is the manual, and this
file does not repeat it.

## When you do this, read this

| When you | Read |
|---|---|
| Change what the gateway decides, or any part of the security chain | `docs/security-assumptions.md`, then the file for the assumption you touch, `docs/assumptions/<id>.md` |
| Need to know why a control exists, or which test proves it | `security/assurance-case.md` and `security/asvs/README.md` |
| Add a route to an app, or change who may reach one | `design-docs/who-can-reach-what.md` and the README section "Using it in a server repo" |
| Change sign-in, passkeys or the break-glass cards | `design-docs/signing-in.md`, `design-docs/passkeys.md` and `design-docs/break-glass-cards.md` |
| Change how an admin page looks, or the copy of Label it uses | `design-docs/label.md` |
| Add or change a setting | The README section "Configuration", and `deploy/` for the reference wiring |
| Change what the gateway stores | `design-docs/what-the-gateway-holds.md` |

## Build and test

Run these from the repository root. They are the same checks that `.github/workflows/ci.yml` runs.

```
go vet ./...
go test -race -timeout 20m ./...
go vet -tags demo ./... && go test -tags demo -timeout 20m ./...
scripts/check-no-demo.sh
scripts/e2e.sh
scripts/security-mutate.sh
scripts/regen.sh
```

The end-to-end suite needs Docker with Compose v2. Run `scripts/regen.sh`
after a change to an assumption or to the code that the generated files
describe, and commit what it rewrites, because CI fails when a generated file
is stale.
