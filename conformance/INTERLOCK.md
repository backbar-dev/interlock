# Interlock against the sign-in conformance suite

The suite runs against Interlock in process (`TestConformanceInterlock` in
`internal/server`). The adapter signs in at the sign-in host and hands
each session off to each address. It requests a kept session when the
case calls for one. It uses the development cookie names without TLS.

The test pins each result and message in `interlockExpected` in
`conformance_expected_test.go`. Inspect any change before using
`-update-conformance` to rewrite the pins, then update this table.

On this draft, 14 of 26 cases pass, 10 fail and 2 skip.

| Case | Result | Reason |
|---|---|---|
| 1 Admit with four headers | pass |  |
| 2 No role, no loop | pass |  |
| 3 Stranger sent to `/_backbar/start` | pass | Only `rd` travels to the app start path. Only that path sets state. |
| 4 Two cookies of one name | pass | Duplicate host cookie names are refused. |
| 5 Renewal attributes | expected failure | The development renewal lacks the TLS prefix and Secure. |
| 6 Cookie refused on another address | pass | Each app cookie belongs to one address. |
| 7 Return address outside the server | expected failure | The adapter lacks the Mint hook. |
| 8 Code without the state cookie | expected failure | The adapter lacks the Mint hook. |
| 9 Sign-out ends every address | pass | A same-origin POST ends the session at every address. |
| 10 Idle and absolute limits | pass | Includes a kept session on the standard server. The hook omits Max-Age. `TestKeptSessionHasNoIdleLimit` checks both addresses directly. |
| 11 Removed role refused | pass |  |
| 12 Forged `Remote-*` | pass |  |
| 13 Second factor on a health server | skipped | The fixture is not health-class. |
| 14 Non-2xx answers carry cookies | expected failure | The development state cookie lacks the TLS prefix. |
| 15 `/_backbar/` paths | pass | The gateway owns the reserved paths. |
| 16 No network extension | skipped | The service declares network readers. |
| 17 Network not granted | pass | A role assignment cannot replace the copy’s grant. |
| 18 `X-Auth-Require: person` | expected failure | The adapter lacks a card session hook. |
| 19 Client address | pass | The gateway checks the forwarded address against the granted network. |
| 20 Domain cookie | expected failure | The development name matches the cookie the case expects to refuse. |
| 21 Open redirect | expected failure | The adapter lacks the Mint hook. |
| 22 Sign-out method | pass | GET and cross-origin POST cannot sign out. Same-origin POST can. |
| 23 Cookie name case | pass | Cookie names are case sensitive. |
| 24 Reader kind | expected failure | The adapter lacks a card session hook. |
| 25 Stable key | expected failure | The email address is still used as a key and survives account recreation. |
| 26 No `X-Auth-Readers` | expected failure | The adapter lacks a card session hook. |
