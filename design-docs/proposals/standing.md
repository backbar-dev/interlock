# Standing: suspending one person's access

Status: a design, approved in direction by the owner on 14 December 2026.
Nothing here is built. The tests are written from this page before the code.

## The problem

Interlock has no way to stop one person with one action. To stop a person
today, a sysadmin ends their sign-ins, takes each role, and removes them from
each list and team. A person at a trusted organisation can still sign in
afterwards, and everything taken away has to be given again by hand if the
stop was a mistake. The approved access model has five stations (Badge,
Standing, Door, Team, Role), and the second has nothing behind it.

## The rule

A person is either **in good standing** or has their **access suspended**. A
sysadmin suspends access for one email address and restores it later. The
words on the pages are "In good standing", "Access suspended", "Suspend
access" and "Restore access".

While an address is suspended:

1. Every sign-in of the address ends at the moment of suspension.
2. No new sign-in of the address can start, by emailed code, by passkey or by
   an invitation.
3. No request of the address is admitted to any app, whatever role, list,
   team or organisation would otherwise admit it.
4. An app that reads a list's members from Interlock is not given the
   address.

Suspension keeps everything the person holds: roles, list and team
memberships, passkeys, end dates and open invitations. Restoring access
returns the person to exactly what they held, less anything that ended in the
meantime.

## What holds

1. **One stored fact.** A row for the address in one table is the whole of
   the state. It is never in a cookie or a session, and it has no end date.
2. **Sessions end first.** Suspending ends the address's sessions and writes
   the row under the lock that every sign-in takes, in the manner of
   `revokeAnd`. If the sessions cannot be ended, the row is not written and
   the sysadmin sees the failure. No session of the address can begin in
   between.
3. **A new session is refused under the same lock.** The check that a
   sign-in's passkey or card is still good (`grantStillValid`) also refuses a
   suspended address, so every way of starting a person's session is covered
   by one check.
4. **Admission refuses as well.** `policy.Decide` refuses a suspended
   person's session at a Standing step, after the checks on the kind of
   session and before the app, its conditions, the team and the roles. The
   refusal has its own outcome and reason, and is written to the access log.
   Since rule 2 ends the sessions, this step is defence in depth, and it is
   what the path instrument reads.
5. **It applies to a person's own sign-in only.** Staff, visiting and guest
   sessions are refused. A break-glass card and a listed network identify
   nobody, so suspension cannot stop the person from using either. The page
   says so when a sysadmin suspends access.
6. **A sysadmin cannot be suspended.** An address in the server's list of
   sysadmins is refused, the sysadmin's own address included. A sysadmin is
   removed in the server's settings.
7. **Any address can be suspended**, whether or not Interlock has seen it,
   so that a guest's address or a person who has not yet signed in can be
   stopped.
8. **The person learns of it only after proving the address.** The sign-in
   page answers a suspended address as it answers any other, and the code or
   passkey is checked as usual. Only then is the person shown that access is
   suspended. Someone who does not hold the mailbox or the passkey learns
   nothing.
9. **Nothing is spent.** A refused sign-in does not accept an invitation,
   spend a passkey setup code or add a passkey.
10. **Suspending and restoring are recorded** in the admin audit, and the
    other sysadmins are emailed, as for every change a sysadmin makes.
11. **Deleting a guest's details does not lift a suspension.**
12. **It fails closed.** If the store cannot be read to answer whether an
    address is suspended, a sign-in is refused and admission answers that
    the service is unavailable, as for any other fault in the role data.

## What it does not do

- It does not remove anything. A final removal of every role and membership
  is a different action and is not built.
- It does not suspend a group, an app or a team.
- It does not expire. A suspension lasts until a sysadmin restores access.
- It does not pause the review that removes access unused for 180 days. A
  role can therefore be removed while its holder is suspended.

## Questions for review

- **A restore from a backup taken before the suspension** brings back a
  store without the row. The restore should say so, or the row should be
  carried across.
- **The cache of role data** lasts 15 seconds. Rule 2 makes the cache
  harmless for sessions that exist, and rule 3 reads the store directly. The
  review should confirm no path admits a suspended person inside that
  window.
- **Email to the person.** The design sends none, because a suspension may
  follow a compromised mailbox. The person learns at their next sign-in.

## The pages

- A person's page shows the standing beside "Credentialed as", with the
  action. The page that confirms a suspension states rule 5 and what is
  kept.
- The People list filters by standing.
- The path instrument stops at Standing for a suspended person.

The wording is the owner's to approve, string by string.
