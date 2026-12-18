# Interlock against the sign-in conformance suite

Interlock at this commit has the `/_backbar/` paths, a per-address session
cookie and `GET /features`, and it reads `X-Auth-Readers`. The suite runs
against it in process (`TestConformanceInterlock` in `internal/server`), on a
test server without TLS, so its cookies carry no `__Host-` prefix and no
`Secure`. The adapter signs a person in with the `SignIn` hook: one browser
for each Login signs in at the sign-in host with an emailed code, ticking
"Keep me signed in" when the case asks for a kept session, and hands the
session off to each address. The adapter does not yet play the sign-in host
in `Mint`, and has no network hooks. Its card hook makes a card through the
administrator's form for the fixture's card role, which the adapter's
manifest names on a `@card-may-hold` line with a card page, scans it and
follows the hand-off to the copy. The test pins each case's
result and messages in `interlockExpected` (`conformance_expected_test.go`),
and fails when a case passes, skips or fails otherwise, or gives other
messages. Run it with `-update-conformance` to rewrite the pins, then update
this table. The failures are the work list, and most are the adapter's.

28 cases: 12 pass, 13 fail and 3 skip. Case 27 is not in the suite yet.

| Case | Result | Reason |
|---|---|---|
| 1 Admit with four headers | pass | |
| 2 No role, no loop | pass | |
| 3 Stranger sent to `/_backbar/start` | expected failure | the redirect adds the hint `rqr` beside `rd` |
| 4 Two cookies of one name | pass | |
| 5 Renewal attributes | expected failure | the test server runs without TLS, so the cookie is `backbar-session` without `Secure` |
| 6 Cookie refused on another address | pass | |
| 7 Return address outside the server | expected failure | the adapter does not play the sign-in host in `Mint` |
| 8 Code without the state cookie | expected failure | as case 7 |
| 9 Sign-out ends every address | pass | |
| 10 Idle and absolute limits, and a kept session | pass | the kept cookie's `Max-Age` is not read, because the adapter signs in by the hook |
| 11 Removed role refused | pass | |
| 12 Forged `Remote-*` | pass | |
| 13 Second factor on a health server | skipped | the fixture is not health-class |
| 14 Non-2xx answers carry cookies | expected failure | without TLS the state cookie is `backbar-state` |
| 15 `/_backbar/` paths | pass | |
| 16 No network extension | skipped | the service declares network readers |
| 17 Network not granted | expected failure | the adapter has no network hooks |
| 18 `X-Auth-Require: person` | expected failure | as case 17 |
| 19 Client address | expected failure | as case 17 |
| 20 Domain cookie | expected failure | the test's cookie name, `backbar-session`, is the one without TLS, so a planted cookie of that name is read |
| 21 Open redirect | expected failure | as case 7 |
| 22 Sign-out method | pass | |
| 23 Cookie name case | pass | |
| 24 Reader kind | expected failure | the card part passes; the network part fails as case 17 |
| 25 Stable key | expected failure | `Remote-User` is the email address, and an account made again has the same key |
| 26 No `X-Auth-Readers` | expected failure | as case 17 |
| 28 Directory | skipped | Interlock does not offer the directory yet, so it does not declare `directory` |
| 29 Card rule | pass | |
