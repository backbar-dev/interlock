---
title: Standing
summary: Whether one email address is in good standing or has its access suspended, which a sysadmin can change.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 10
lastmod: 2026-12-14
---

*A hold on one name at the front desk, which stops the person without taking anything away.*

## Definition

Standing is whether one email address is in good standing or has its access suspended.

## Stations

- Standing

## Allowed

- A sysadmin can suspend access for one email address, whether or not Interlock has seen the address.
- A sysadmin can restore access, which returns what the address still holds.
- A suspension signs the address out on every device, and refuses every later sign-in and every request from the address at every app.
- An app that reads a list's members is not given a suspended address.

## Limits

- A suspension only stops one address, including any tagged form. The person's other addresses still work.
- A suspended person can still use a break-glass card or a listed network.
- A suspension is never applied to a sysadmin's address.
- A suspension keeps the roles, list memberships, team memberships, passkeys, end dates and open invitations that the address holds.
- A suspension is only shown to a person who has proved the address.
- Interlock only emails a suspended address a sign-in code that the person asks for.
- A suspension has no end date.

## Ends when

- A sysadmin restores access.
- The address is added to the sysadmin list in the settings, which then overrides the suspension.

## The pages must show

- The standing of the address, beside how the person is credentialed.
- A button to suspend access when the address is in good standing, with what a suspension covers and keeps, and a button to restore access when it is suspended.
- That the settings override a suspension that is on record for a sysadmin's address.
- A person who has proved a suspended address is shown "Access suspended".

## Easily mistaken

The access review and end dates carry on during a suspension, so restoring access returns only what the address still holds.

## Today

- The People list has no filter by standing yet.
- The path instrument has no stop at Standing for a suspended address yet.
- The access review's summary to sysadmins has no line yet for access removed without a notice, because the person was suspended.
- An app that read a list's members before a suspension keeps its own copy, which Interlock cannot recall.
- A request already being answered when a suspension is saved finishes, and a signed note already issued runs out by itself.
- The sheet's words for the pages are drafts that the owner has yet to approve, apart from the four on the buttons and the standing.

## Evidence

```text
status built
can 1: code internal/server/standing.go handleAdminSuspend; code internal/store/standing.go SuspendAccess; test TestStandingUnknownAddressCanBeSuspended; test TestStandingSuspendRestoreRoundTrip
can 2: code internal/server/standing.go handleAdminRestore; code internal/store/standing.go RestoreAccess; test TestStandingRestoreReturnsWhatWasHeld
can 3: code internal/server/sessions.go readSession; code internal/server/sessions_end.go grantStillValid; test TestStandingOwnPagesRefuseASuspendedSession; test TestStandingUnreadableRefusesTheGrantCheck; code internal/policy/policy.go Decide; code internal/server/admission.go carryOut; test TestStandingSuspendEndsEverySession; test TestStandingStopsStaffMembersAndGuests; test TestStandingRefusesEveryPersonKind; test TestStandingAdmissionRefusesASessionThatSurvived
can 4: code internal/server/members_api.go handleGroupMembers; test TestStandingMemberReadersOmitTheAddress
never 1: code internal/authz/authz.go BaseAddress; code internal/server/standing.go standingKey; test TestBaseAddress; test TestStandingFormRefusesALocalPartThatBeginsWithAPlus; test TestStandingNormalisesTheAddress; test TestStandingTaggedAddressRefusedAfterProof
never 2: code internal/policy/policy.go Decide; test TestStandingDoesNotChangeACardOrANetwork
never 3: code internal/server/standing.go isSysadminAddress; test TestStandingSysadminCannotBeSuspended; test TestStandingSettingsWinForASysadmin
never 4: code internal/store/standing.go SuspendAccess; test TestStandingKeepsEverythingHeld; test TestStandingSurvivesGuestDeletion
never 5: code internal/server/standing.go standingAfterProof; test TestStandingCodeSignInRefusedOnlyAfterProof; test TestStandingPasskeySignInRefusedOnlyAfterProof
never 6: code internal/server/reminders.go sendReminders; code internal/server/access_review.go sendUnusedNotice; code internal/server/team_review.go sendTeamNotice; code internal/server/new_browser.go notifyNewBrowser; code internal/server/admin_invite_send.go planInvites; code internal/server/admin_invite_send.go handleAdminInviteResend; code internal/server/passkeys_page.go notifyPasskeysRemovedByAdmin; test TestStandingNoResendToASuspendedAddress; test TestStandingHoldsBackThePasskeysRemovedNotice; test TestStandingReminderIsLeftForTheNextRunWhenUnreadable; test TestStandingHoldsBackTheReminder; test TestStandingHoldsBackTheAccessReviewNotice; test TestStandingHoldsBackTheTeamNotice; test TestStandingHoldsBackTheNewBrowserNotice; test TestStandingNoInvitationToASuspendedAddress
never 7: code internal/store/standing.go Suspended; test TestStandingIsNotSweptAway; test TestStandingRestoreReturnsWhatWasHeld
ends 1: code internal/server/standing.go handleAdminRestore; test TestStandingRestoreReturnsWhatWasHeld
ends 2: code internal/server/standing.go isSysadminAddress; code internal/server/standing.go warnSuspendedAdmins; test TestStandingSettingsWinForASysadmin; test TestStandingStartUpWarnsOfASuspendedSysadmin
mistaken 1: code internal/server/access_review.go sendUnusedNotice; test TestStandingHoldsBackTheAccessReviewNotice; test TestStandingRestoreReturnsWhatWasHeld
```
