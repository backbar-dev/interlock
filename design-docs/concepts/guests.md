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

- A guest can use the pages that the app gives to the app's User role.

## Never allowed

- Guests never hold a role above User.
- A role given to guests never admits anyone to an app that needs an approved passkey.
- A guest's sign-in is never remembered on a device, and a guest's sign-in never stays valid for more than 1 hour without use.
- Interlock never keeps an account record for a guest.

## Ends when

- Once no app is open to guests, each guest is signed out at the guest's next request.
- A guest deletes the guest's own details. Deleting the details signs the guest out on every device and removes the guest's passkeys and the guest's places on hand-kept lists.

## The pages must show

- The amber Guests token on the app.
- How many guests have used the app recently.

## Easily mistaken

Guests cannot be listed or removed one by one, because Interlock keeps no guest accounts.

## Today

- Interlock keeps a guest's passkeys and the guest's places on hand-kept lists until the guest deletes the guest's details.
- Taking the guests' role from one app stops guests reaching that app, but no test covers that case alone, so the register does not list the case as a rule.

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
