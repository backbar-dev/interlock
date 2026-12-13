# An app that needs a verified passkey

Status: a held draft. Nothing here is switched on by default, and the scaffold
does not yet render the manifest line. The owner approved the wording and
settled the four open questions on 14 December 2026.

## The problem

Every sign-in to the gateway starts from an emailed code, and a passkey is
added from a session that an emailed code started (G18). A passkey therefore
resists phishing at sign-in, but nothing stops whoever controls the mailbox
from adding one of their own. An app cannot ask for more than the mailbox
gives. The Australian Signals Directorate's Essential Eight asks for
phishing-resistant multi-factor authentication for sensitive systems, and the
gateway has no way to let one app demand it.

## The rule

An app is marked in the app roles manifest:

    @require<TAB>app<TAB>passkey

`@require` puts a condition on an app's door. Every admission to the app
must meet the condition, whatever role the reader holds. `passkey` is the
one condition the gateway knows. The owner decided on 14 December 2026 that
conditions are one concept, so the rule was folded into this line before
the draft was opened.

A marked app admits only a person's own sign-in that was made with a
**verified passkey**, and that person must still hold a role in the app that
admits them. Nothing else is admitted there: not a sign-in by emailed code,
not a passkey that is not verified, not a listed network, not a break-glass
card, not the deploy check.

A passkey is verified only when its owner adds it with a **setup code** that
an administrator created for them. The administrator gives the setup code to
the person directly, outside the inbox. The setup code is the second channel:
an attacker who holds only the mailbox cannot add a verified passkey.

The rule is off unless the manifest marks an app. While no app is marked, no
page changes, no handler answers, and no passkey is stored as verified.

## What holds

1. **The grade is set once.** `passkeys.verified` is written when the passkey
   is stored and never afterwards. A passkey added any other way is replaced,
   not upgraded. `CreatePasskey` refuses a passkey marked verified; only
   `CreateVerifiedPasskey` stores one.
2. **One code, one passkey, one person.** `CreateVerifiedPasskey` deletes the
   code and stores the passkey in one transaction. The code must be the
   current, unexpired code of the passkey's own address. A code that was
   spent or replaced, or has expired, stores nothing. There is no page to
   withdraw a code: an administrator replaces it, and the new code is the
   only one that works.
3. **Only the hash is stored.** The code is shown to the administrator once.
   It lasts 24 hours.
4. **The setup code stands in for the recent emailed code.** An ordinary
   passkey still needs a session that an emailed code started within 15
   minutes (G18). A person who enters their setup code needs no such
   sign-in: a session of any age, and one started with a passkey, may add
   a verified passkey. The passkey is stored only while the code is still
   good, so the session gains nothing without the code. The setup code
   does not stand in for an administrator's second factor.
5. **The session's mark comes from the passkey's row.** At sign-in the
   session row records `passkey_verified` from the passkey that started it.
   The mark is never in a cookie and no renewal changes it. Removing the
   passkey ends the session, as it always has (G20).
6. **Old data fails closed.** Every passkey and session from before the
   columns reads as not verified.
7. **The manifest line fails closed.** A `@require` line is recognised
   however it is spaced or cased. A line the gateway cannot apply in full
   (no declared app, no condition, or a condition it does not know) stops
   the gateway from starting, and the deploy's configuration check reports
   it first. Card lines for a marked app are skipped.
8. **Wrong codes are limited** per client address and per person, with the
   limits of the authenticator setup code.
9. **A restore voids pending codes**, with the other setup codes.
10. **Deleting an account deletes its pending code**, and so does an
    administrator removing a person's passkeys.
11. **Every code created is in the admin audit**, the other administrators
    are emailed, and a verified passkey added is recorded with the person as
    the actor.

12. **A network's role and a guests grant do not count.** At such an app a
    person is admitted by what they hold themselves, and the admin pages
    offer neither holder for the app's role. The independent review found
    that a role given to a listed network admitted a verified person who
    held no role of their own; the fix and its test are in this change.

## What the rule does not do

- It does not defend against an administrator, or against someone who holds
  an administrator's session at the admin tier. An administrator can give a
  role and create a setup code for any address. For that reason an
  administrator may create a code for themselves: refusing would add a step
  and close nothing.
- It does not tell the app how the person signed in. The signed note carries
  no new claim. The gateway refuses before the app is reached.
- It does not check the authenticator's make or model (attestation).

## Settled by the owner, 14 December 2026

- **A role given to guests** does not count at such an app. The grant is
  made on the admin pages and not in the manifest, so the deploy cannot
  see it. The gateway therefore leaves the grant out at admission and
  does not offer it for the app.
- **A wrong setup code locks the step for 15 minutes.** Someone who holds a
  person's mailbox can keep that person from entering their real code. The
  owner accepted this.
- **Enrolment before switch-on.** The setup-code pages appear only once an
  app is marked, so the people of an app that is already in use are refused
  from the moment the line is deployed until each has added a verified
  passkey. No separate setting opens enrolment first.
- **The setup code stands in for the recent emailed code** (point 4).

## Still open

- **The admin pages still list a grant that does not count.** A network or
  guests grant made before an app was marked stays in the app's role rows,
  and a person's reach can show the app through it. Admission and the
  headers are right; only the display is behind.

- **Rollback.** A release from before this change does not void pending
  setup codes when it restores a backup.
- **Team apps.** The rule composes with `@team`: the passkey check comes
  first, then the team check.
- **The scaffold** must render the line from an app's snippet before any
  server can use the rule.

## Where it is

| Part | File |
| --- | --- |
| Manifest line | `internal/roles/manifest.go` |
| Admission | `internal/policy/policy.go` (`Decide`, `byNetwork`) |
| Storage | `internal/store/passkey_setup.go`, `schema.go` (`laterColumns`) |
| Setup code, pages | `internal/server/passkey_required.go` |
| Registration | `internal/server/passkeys_register.go` |
| Session mark | `internal/server/sessions.go`, `signin_code.go` |
