# Interlock against the sign-in conformance suite

Interlock at this commit follows the earlier gateway contract. It has no
`/_backbar/` paths, no per-address `__Host-backbar-session` cookie, no
`GET /features`, and it does not read `X-Auth-Readers`. The suite runs against
it in process (`TestConformanceInterlock` in `internal/server`), with the
`SignIn` hook, because Interlock signs a person in at its own host. The test
pins each case's result and messages in `interlockExpected`
(`conformance_expected_test.go`), and fails when a case passes, skips or fails
otherwise, or gives other messages. Run it with `-update-conformance` to
rewrite the pins, then update this table. The failures are the work list.

26 cases: 11 pass, 13 fail and 2 skip. On this branch of the draft stack the adapter hands each session off to
each address, and the pins in `conformance_expected_test.go` are the record;
the reasons in the table are brought up to date in #40.

| Case | Result | Reason |
|---|---|---|
| 1 Admit with four headers | pass | |
| 2 No role, no loop | pass | |
| 3 Stranger sent to `/_backbar/start` | expected failure | sends a stranger to the sign-in host's `/login`, not to `/_backbar/start` on the address |
| 4 Two cookies of one name | pass | holds for `vps_auth_session`, the earlier cookie name |
| 5 Renewal attributes | expected failure | renews `vps_auth_session` with a Domain, no Secure and no `Priority=High` |
| 6 Cookie refused on another address | expected failure | its one cookie has a Domain on the parent domain, so every address accepts it |
| 7 Return address outside the server | expected failure | no `/_backbar/start` |
| 8 Code without the state cookie | expected failure | no `/_backbar/session`, no state cookie, no one-time code bound to an address |
| 9 Sign-out ends every address | expected failure | no `/_backbar/sign-out`; sign-out is the sign-in host's `/logout` |
| 10 Idle and absolute limits | pass | |
| 11 Removed role refused | pass | |
| 12 Forged `Remote-*` | pass | |
| 13 Second factor on a health server | skipped | the fixture is not health-class |
| 14 Non-2xx answers carry cookies | expected failure | no `/_backbar/start` or `/_backbar/session` to follow |
| 15 `/_backbar/` paths | expected failure | every `/_backbar/` path answers 404 |
| 16 No network extension | pass | |
| 17 Network not granted | skipped | `/features` is absent, so no network readers are declared |
| 18 `X-Auth-Require: person` | skipped | as case 17, and no cards are declared |
| 19 Client address | skipped | as case 17 |
| 20 Domain cookie | expected failure | sets its session cookie with Domain on the parent domain |
| 21 Open redirect | expected failure | no `/_backbar/start` |
| 22 Sign-out method | expected failure | no `/_backbar/sign-out` |
| 23 Cookie name case | pass | holds for `vps_auth_session` |
| 24 Reader kind | expected failure | does not read `X-Auth-Readers`, so a person is admitted on a route that omits person |
| 25 Stable key | expected failure | `Remote-User` is the email address, and an account made again has the same key |
| 26 No `X-Auth-Readers` | skipped | as case 18 |

The passes for cases 4 and 23 are for the earlier cookie name. They show that
the suite's check can be met by Interlock's cookie, not that
`__Host-backbar-session` exists. Cases 17, 18, 19 and 26 will run, and will
probably fail, once Interlock serves `/features`.
