# Standing: independent review of the design

Status: the reviewer's notes on `standing.md`, written before any production
code. The tests named at the end are written from the design as amended by
the high and medium findings here.

Each finding gives its severity, the condition under which a stated rule
does not hold, and the change the design should make. File and function
names are those on `main` at the time of the review.

## Findings

### 1. The invitation is accepted before any check under the lock (high)

`handleVerifyCode` (`signin_code.go`) calls `acceptInvite` as soon as the
code is accepted (`store.ConsumeOK`), and only afterwards calls
`completeLogin`, which reaches `startSession` and `grantStillValid`. If the
suspension check lives only in `grantStillValid`, as rule 3 says, a
suspended person who proves the mailbox accepts the invitation and gains the
role before the sign-in is refused. Rule 9 then fails.

Recommended change: the design should say that the standing check runs at
two points. The first is immediately after proof (after `ConsumeOK` in
`handleVerifyCode`, after `VerifyAssertion` in `handlePasskeyLogin`) and
before `acceptInvite` or any other write that grants something. The second is the authoritative check in `grantStillValid`
under `l.write`. Because a suspension can still land between the first check
and `acceptInvite`, `AcceptInvitation` should also refuse inside its own
transaction when the address has a suspension row, or `acceptInvite` should
run under `l.write` with the check.

### 2. A plus-tagged form of the same mailbox is a different person (high)

Addresses are compared after `normalizeEmail` (lower case, trimmed), and
`validEmail` and `plainAddress` accept `amy+x@example.com`. A person
suspended as `amy@example.com` who works at a staff domain can therefore
sign in as `amy+x@example.com`: the emailed code reaches the same mailbox,
the domain group makes the address staff, and every role held through the
domain group admits it. `sessionsForKey`, the cutoffs and `signInEnded` all
compare the address exactly, so nothing else stops it.

Recommended change: the design should state that the stored key is the
address with any `+tag` removed from the local part, and that every check
(sign-in, admission, member readers, rule 6) compares that base form. A
suspension of `amy+old@example.com` then stops `amy@example.com` and every
tagged form. The owner should confirm this, since a domain could in
principle use `+` as an ordinary character; the reviewer knows of no such
domain among the deployments.

### 3. An alias at a staff domain is not covered, and the page should say so (medium)

A person with two mailboxes at a staff domain (`jsmith@` and
`john.smith@`, the case `address_form.go` exists for) can sign in under the
one that is not suspended and receive every role held through the domain
group. The gateway cannot tell that the two addresses belong to one person.

Recommended change: add to "What it does not do" that a suspension stops
one address, not a person, and that a role held through a domain group is
still reachable from any other mailbox the person holds at that domain. The
confirmation page should say this beside rule 5. Where the domain has an
expected address form, the confirmation page can note that a suspended
address in that form may have an alias.

### 4. A restore from a backup lifts a suspension silently (high)

The design raises this as a question. The restore guard (`internal/restoreguard`)
already records every removal in a ledger and replays it after a restore,
so the same mechanism answers it. Without it, the likely moment for a
restore (recovery after an incident involving the person) brings back the
store without the row, and the person signs in again unnoticed. A restored
database can also bring back the person's session rows, which
`loadSessions` loads at start-up.

Recommended change: record a suspension in the ledger as a removal of its
own kind (args: the address) before the row is written, through the
wrapped store (`restoreguard.Wrap`), and replay it by writing the row and
ending the address's sessions. Restoring access is not replayed, in keeping
with "replay only narrows", so a restore can re-suspend someone whose
access was restored after the backup; the restore report should say so,
naming the count rather than the address.

### 5. The refusal needs its own error, distinct from a removed grant (medium)

`grantStillValid` returns `errGrantGone` for a removed passkey or card, and
its callers treat that error in three different ways: `completeLogin` shows
"you were signed out on every device", `convertLegacy` refuses the old
cookie, and any other error makes `convertLegacy` answer 503 and keep the
cookie (`errSessionsUnavailable`). If the suspension refusal reuses
`errGrantGone`, a proven person is told the wrong thing; if it is a plain
error, the sign-in path answers 500 and the legacy path 503.

Recommended change: the design should name a separate sentinel (for
example `errSuspended`), shown by `completeLogin` as the suspended page,
treated by `convertLegacy` as a refusal, and by `endOthersAndRotate` as the
session having ended. The suspension should also be passed to `revokeAnd`
as a key (the address), so the cutoff is written: that refuses an old
cookie in `legacyEnded` and a sign-in already under way in `signInEnded`
before the row exists.

### 6. Mail continues to a suspended address (medium)

The design sends no mail about the suspension, but the ordinary mail goes
on: role-ending reminders (`reminders.go`), the access review's notice
before removal (`access_review.go`), invitation emails a sysadmin creates,
team notices and the new-browser notice. If the mailbox is the reason for
the suspension, these tell its holder what the person still holds, and the
review notice invites a sign-in that will be refused.

Recommended change: the design should say that a suspended address is sent
no mail other than a sign-in code it asks for. The access review should
then record its notice as withheld and go on to remove the grant at the
usual time, so that rule "does not pause the review" still holds; the
week's summary to the sysadmins can name the grant instead. Creating an
invitation for a suspended address should be refused on the check page.

### 7. Where admission reads the standing from is not stated (medium)

Rule 4 puts the check in `policy.Decide`, which is pure, so the handler
must fill `Reader.Suspended`. The design does not say whether it comes from
the role data held in memory (refreshed every 15 seconds and kept up to the
outage ceiling on a read failure, `rolesUnavailable`) or from the store at
each request. Rule 12 says admission fails closed "as for any other fault
in the role data", which means a copy up to the outage ceiling old is
decided from. That is acceptable only because rule 2 ends the sessions
first, and the design should say so rather than leave it to be inferred.

Recommended change: hold the suspended addresses in the role data, update
the copy in memory under the lock in the same step that writes the row (not
only invalidate it with `forgetRoles`), and state that admission follows
the role data's outage ceiling. The sign-in check (rule 3) and the member
readers read the store directly and fail closed at once.

### 8. An address added to ADMIN_EMAILS while suspended (medium)

Rule 6 refuses to suspend a sysadmin, but a suspended address can later be
added to `ADMIN_EMAILS`. The design does not say which wins. If the row
wins, the new sysadmin cannot sign in, and a server with one sysadmin
cannot be repaired from the pages. If the settings win silently, the row
stays and takes effect again when the address leaves the list.

Recommended change: the settings win. A suspension row for an address in
`ADMIN_EMAILS` is not applied, the gateway logs one warning at start-up
naming the count, and the person's page shows that the setting has
overridden the suspension. Rule 6 should also compare base forms (finding
2), so `admin+x@example.com` cannot be suspended when `admin@example.com`
is a sysadmin.

### 9. The Standing step's place and outputs in Decide (low)

The package comment of `internal/policy` says standing is decided in the
server, not in `Decide`, so it needs updating. The design says the step
comes "after the checks on the kind of session and before the app"; read
literally, that is after the `Unknown` and `Smoke` refusals and before the
no-app, person-only and manifest checks, the passkey condition and teams.
The design should also say that the refusal sets no `User`, `Roles`,
`Reader` or `Team`, that `MayRecheck` is false (a fresh read of groups
cannot change it), and that `Outcome.String` gains an entry, since it
indexes an array and an unlisted outcome would panic.

### 10. What /verify does with a refused session (low)

A session refused at Standing should not exist (rule 2), so when one is
seen it is a sign of a fault such as a restored database. The design does
not say how the handler carries out the new outcome. Leaving the cookie in
place, as for `Denied`, lets the session keep renewing (`renewSessionWith`
does not consult the standing).

Recommended change: carry out `DeniedSuspended` as the handler carries out
an unknown kind: end the session, mark it ended for the sites
(`markIfEnded`), and send the request to the sign-in page, which then
answers as rule 8 says.

### 11. Ordering of the writes when the row cannot be written (low)

Following `revokeAnd`, the sessions end first and the row is written as
the change. If the row's write fails after the sessions have ended, the
person is signed out but not suspended, and can sign in again at once.

Recommended change: the design should say the sysadmin is told that the
suspension was not saved in that case. The cutoff written by `revokeAnd`
(finding 5) narrows the gap for sign-ins under way.

### 12. Rule 8 fits the flow only if /request ignores standing (low)

`handleRequest` decides `permitted` through `loginRole` and sends a decoy to
any address that is not permitted. If a builder folds suspension into
`loginRole`, a suspended person receives no code, never proves the
address, and never learns of the suspension; the response to `/request`
stays the same, but `loginRole`'s extra store read would also change the
time `/request` takes for a suspended address.

Recommended change: state that `/request`, `/invite/send` and the passkey
challenge do not consult standing, so a real code is sent and every answer
before proof is unchanged. The standing is read only after `ConsumeOK` or a
verified assertion, where the response already differs by outcome. A wrong
code for a suspended address must give exactly the page a wrong code gives
any address.

### 13. Requests and notes already under way (note)

"Every sign-in ends at the moment of suspension" holds at the gateway. A
request that passed `resolveSession` just before the lock was taken is
still decided, an app may hold its own session for the person, and a note
(`internal/assertion`, `Lifetime` 60 seconds) may still be presented
within its lifetime. The ended sessions are recorded (`recordEnded`), so
the sites are asked to delete what they saved. The design should say
"at the gateway" and rely on that mark for the apps.

### 14. Network and card admission stay as stated (note)

Rule 5 is consistent with `Decide`: a card's `Email` is its label, and a
request with no session carries no address. A suspended person's session at
an app that a network would admit should still be refused at Standing,
rather than fall through to the network as a card away from its own app
does. The person can reach that app anonymously by clearing the cookie,
which rule 5 already accepts.

### 15. The review may remove roles while suspended (note)

A suspended person cannot use a role, so a suspension longer than the
review's threshold removes the person's reviewed grants. "Restoring access
returns the person to exactly what they held" is then not true. The
confirmation page should say so, since the design already accepts it.

### 16. Paths confirmed as covered (note)

Every way a person's session starts goes through `startSession` or
`endOthersAndRotate`, both of which call `grantStillValid` under `l.write`:
the emailed code, the passkey and the invitation (`completeLogin`), the
admin step (`totp_setup.go`, with `SID`), the new token after "sign out
other sessions" (`own_sessions.go`, `admin_sessions.go`) and the
demonstration build's personas (which sign in by code). The legacy cookie
conversion (`convertLegacy`) calls `grantStillValid` too, but without the
session's kind (finding 5). Renewal (`renewSessionRow`) never creates a row
and finds an ended session gone under the lock. A team choice changes no
session. Adding a passkey (`storePasskeyIfLive`) needs the session to be
live under the lock, and entering a setup code needs a session. The deploy
check's session (`smoke.go`) is created directly, but it is no person's.
The demonstration build does not route the admin pages, so suspension is
not reachable there.

### 17. Member readers (note)

`handleGroupMembers` filters with `known`. The suspended addresses should be
removed in the same loop, read from the store at each read, with the 503
answer used for an unreadable role data when the suspensions cannot be read.
An app that read the list earlier keeps its own copy; the design cannot
recall it.

## Tests written from the design

Files, each opening with the contract the builder provides:

- `internal/policy/standing_review_test.go`
- `internal/store/standing_review_test.go`
- `internal/restoreguard/standing_review_test.go` (finding 4)
- `internal/server/standing_review_test.go`
- `internal/server/standing_review2_test.go` (sign-in paths, concurrency,
  fail-closed and member readers)

The tests asserting findings 1, 2, 4, 5, 6 (invitation only) and 8 are marked
in their comments as following this review rather than the design as
written.
