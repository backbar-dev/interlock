---
title: Guests
summary: Members of the public who confirm an email address and are admitted to an app that a sysadmin has opened to guests.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 5
lastmod: 2026-12-14
---

*A member of the public who gives a name at the front desk.*

## Definition

A guest is anyone who confirms an email address, admitted to an app that a sysadmin has opened to guests.

## Stations

- Badge
- Door

## Allowed

- A guest can use the pages of the app's User role.

## Limits

- Guests only ever hold the User role.
- Guests are not admitted to an app that needs an approved passkey.
- A guest's sign-in ends after 1 hour without use, and cannot be remembered on a device.
- Interlock keeps no account for a guest.

## Ends when

- Every guest is signed out once no app is open to guests.
- A guest deletes their own details, which signs them out on every device and removes their passkeys and their places on hand-kept lists.

## The pages must show

- The amber Guests token on the app.
- How many guests have used the app recently.

## Easily mistaken

Guests cannot be listed or removed one by one, because Interlock keeps no guest accounts.

## Today

- A guest's passkeys and places on hand-kept lists are kept until the guest deletes them.
- Taking the guests' role from one app closes that app to guests. No test covers this alone, so it is not listed as a rule.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Held; test TestVerifyGuestRoles; test TestGuestRoleAdmitsNormalUsers
never 1: code internal/store/roles.go checkAssignment; test TestNetworkAndGuestsHoldOnlyTheUserRole
never 2: code internal/policy/policy.go withoutGuests; code internal/policy/policy.go heldBySession; test TestPkReviewGuestsGrantDoesNotAdmitAtAPasskeyApp; test TestPkReview2GuestsGrantDoesNotOpenGuestSignInAtAPasskeyApp
never 3: code internal/server/signin_code.go completeLogin; test TestGuestIgnoresRememberMe; test TestGuestSessionRenews
never 4: code internal/server/account_delete.go onlyAGuest; code internal/store/sqlite_groups.go DeleteGuestAccount; test TestGuestDeletesTheirAccount; test TestDeleteGuestAccount
ends 1: code internal/server/verify.go policyWithdrawn; code internal/server/verify.go renewalRole; test TestGuestSessionEndsWhenNoHostIsOpen
ends 2: code internal/store/sqlite_groups.go DeleteGuestAccount; test TestGuestDeletesTheirAccount; test TestDeleteGuestAccount
number 1 hour: internal/config/config.go SESSION_TTL
```
