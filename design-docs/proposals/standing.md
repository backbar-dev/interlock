# Standing: suspending one address's access

Status: a design. The owner approved the direction and the words on
14 December 2026, and answered the three questions that the independent
review raised. Teams were removed from Backbar on 15 December 2026, so what
this design says about teams no longer applies. [The review](standing-review.md) lists its findings, and the
tests beside the code were written from this design before any code.

## The problem

A sysadmin cannot stop one person with one action. Stopping a person today
means ending their sign-ins, taking each role, and removing them from each
list and team. A person at a trusted organisation can still sign in
afterwards. Everything taken away must be given again by hand if the stop was
a mistake.

## The rule

An email address is either **in good standing** or has its **access
suspended**. A sysadmin suspends access for one address, and restores it
later. The pages say "In good standing", "Access suspended", "Suspend access"
and "Restore access".

While an address is suspended:

1. Every sign-in of the address has ended.
2. The address cannot start a sign-in, by emailed code, passkey or
   invitation.
3. Interlock refuses every request from the address at every app.
4. An app that reads a list's members from Interlock is not given the
   address.
5. Interlock only emails the address a sign-in code that the person asks for.

A suspension keeps everything the address holds: roles, places on lists and
in teams, passkeys, end dates and open invitations. Restoring access returns
what the address still holds.

## What a suspension covers

- **One address, in every tagged form.** Suspending `amy@example.com` also
  stops `amy+anything@example.com`. Interlock removes the tag and ignores
  capitals before it stores or compares the address.
- **Not a second mailbox.** A person with two mailboxes at a trusted
  organisation can still sign in with the other one. The confirmation page
  says that a suspension stops one address and not a person.
- **Not a card or a network.** A break-glass card and a listed network
  identify nobody, so a suspended person can still use either. The
  confirmation page says so.
- **Not a sysadmin.** Interlock refuses to suspend an address in the server's
  list of sysadmins, in any tagged form. The settings decide: if a suspended
  address is later added to the list, the suspension is not applied, Interlock
  logs one warning at start-up, and the person's page shows why.
- **Any other address**, whether or not Interlock has seen it.

## How Interlock enforces it

1. **One stored fact.** One row for the address is the whole state. A
   suspension has no end date and is never held in a cookie or a session.
2. **Suspending ends the sign-ins first.** Interlock ends the address's
   sessions and writes the row under the lock that every sign-in takes. The
   address is also given a cutoff, which refuses an old cookie and a sign-in
   already under way. If the sessions cannot be ended, the row is not written.
   If the row cannot be written, the sysadmin is told that the suspension was
   not saved.
3. **Proof comes first, then the check.** The sign-in pages treat a suspended
   address like any other until the person has proved the address with a code
   or a passkey. Nothing before proof reads the standing, so a person without
   the mailbox or the passkey learns nothing, and the timing does not differ.
4. **The check runs twice after proof.** Interlock checks the standing
   straight after proof, before an invitation is accepted or anything is
   spent. Interlock checks again under the session lock when the session would
   start, and this second check decides. An invitation is only accepted for an
   address in good standing.
5. **A refused sign-in has its own answer.** The person sees "Access
   suspended". No session starts, no invitation is accepted, no passkey setup
   code is spent and no passkey is added.
6. **Admission refuses at a Standing step.** The step follows the checks on
   the kind of session and comes before the app, its conditions, the team and
   the roles. The refusal has its own outcome and reason, sends the app no
   identity, offers no recheck, and does not fall through to a network. The
   gateway ends a session refused at this step. The step applies to staff,
   visiting and guest sessions only.
7. **Admission reads the standing from the role data in memory.** Interlock
   updates that copy under the lock when the row is written. During a store
   outage admission answers as the role data's outage rules already say.
   Sign-in and the members answer read the store directly, and refuse when
   the store cannot be read.
8. **A backup restore keeps a suspension.** Interlock records each suspension
   in the restore guard's ledger and makes it again after a restore, ending
   the address's sessions. A restore of access is not replayed, and the
   restore report says so.
9. **Each change is recorded and announced.** Suspending and restoring are
   written to the admin audit under their own names, and the other sysadmins
   are emailed.
10. **Deleting a guest's details keeps the suspension.**

## Mail to a suspended address

Interlock holds back reminders, the access review's notice, team notices,
the notice that a sysadmin removed passkeys and the new-browser notice.
Interlock leaves a suspended address out of the page that checks an
invitation, and refuses to send an invitation to it again. The access review
still removes unused access on time, and the admin audit records each removal
under the access review's name, as for any address.

## What a suspension does not do

- It removes nothing. A final removal of every role is not built.
- It does not suspend a group, an app or a team.
- It does not expire.
- It does not pause the access review, so a long suspension can outlast an
  unused role. Restoring access returns what the address still holds, and the
  confirmation page says so.
- It does not reach past the gateway. A request already being answered
  finishes, and a signed note already issued lasts up to 60 seconds. Interlock
  asks each site to delete what it saved for the person, as it does when any
  sign-in ends.

## The pages

- A person's page shows the standing beside "Credentialed as", with the
  action.
- The confirmation page says what a suspension covers and what it keeps.
- The People list filters by standing.
- The path instrument stops at Standing for a suspended address.

The owner approves each string before it is wired in.
