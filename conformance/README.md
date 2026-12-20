# Sign-in conformance suite

This folder holds the conformance suite of A10.7 in the app definition
(`backbar-dev/machine`, `spec/backbar-yaml/v1/README.md`). It tests any sign-in
service over HTTP, and has one test for each of its 28 cases (case 27 is not
in the suite yet), named
`Case<N>_<name>` in `suite.go` and `TestCase<N>_<name>` in
`conformance_test.go`. A first test, `Features`, checks `GET /features` before
the cases, as A10.4 says.

The suite plays the proxy's part. It sends `GET /verify` with the headers of
A10.2, with the original `Host`, and it follows `/_backbar/start`,
`/_backbar/session` and `/_backbar/sign-out` on each app address.

## Running it against a service

Write a `conformance.Config` and call `conformance.Run(t, cfg)`, or run one
case with its function, such as `conformance.Case8CodeAndState(t, cfg)`.

- `NewWorld(t, fixture)` starts the service in the state the fixture
  describes: two apps (`board` with roles `user` and `admin`, `other` with
  `user` and `auditor`), the sign-in host, and the timings `sign_in.idle`,
  `sign_in.absolute` and `sign_in.role_change`. It is called once for each
  case.
- The `World` it returns makes people (`Grant`, `Revoke`, `DeleteAccount`),
  plays the sign-in host (`Mint`, which must apply the host's own check of the
  return address and return `ErrRefused` for a foreign one) and moves the
  service's clock (`Advance`; a service on the real clock sleeps).
- A service that declares an extension also implements `NetworkWorld` (the
  copy's `@network-grant` and a network's role), `CardWorld` or
  `DirectoryWorld`. The fixture's `board` declares a card role, `oncall`,
  and every card that a case scans holds it; `CardWorld.CardSession` returns
  nil for a role the service makes no card for, such as `user`. Case 28 supplies
  `MEMBER_READERS_FILE` as tab-separated rows and starts and stops individual
  feeds through `DirectoryWorld`. The suite itself sends the bearer token to
  `http://auth-members:8081/v1/groups/<group>/members`, using the copy's
  test listener. Providers that identify staff by domain can admit
  `example.test` and keep `outside.test` for guests. The case checks approval,
  withdrawal, token boundaries, the complete list and its timestamp. It checks
  refusals for addresses in both the body and the headers. A service whose
  role data can be made unreadable implements `RoleDataWorld`, which lets case
  14 check the 503. `HostWorld` shows the sign-in host's own session cookie.
- By default the suite signs a person in by the contract: `/_backbar/start`,
  `Mint`, `/_backbar/session`. A service that cannot do that sets
  `Config.SignIn`, which returns the cookies the browser holds afterwards, the
  cookie that carries the session first.
- A case that needs an extension runs only when `/features` declares it, and
  case 13 only when `Fixture.Health` is true. Case 16 runs only when
  `network-readers` is not declared.

## The stand-in and the mutations

A10.3 also names tests in Chromium and WebKit, for example that a cookie a page
sets with `Domain` is never read. Those browser tests are outside this suite,
which checks what the service sends and accepts over HTTP.

`standin/` is a minimal in-memory implementation of A10. `go test
./conformance/...` runs every case against it, so the suite is satisfiable.
`standin/mutation_test.go` removes one property at a time (48 mutations, at
least one for each case) and requires the mutated stand-in to fail the case it
names and to pass every other case, apart from the cases that rely on that
property as a step.

## Interlock

`INTERLOCK.md` records how Interlock fares. The test is
`internal/server/conformance_test.go`.
