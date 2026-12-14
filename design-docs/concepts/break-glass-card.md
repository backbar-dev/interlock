---
title: Break-glass card
summary: A printed code that opens one page of one app for whoever scans the code and confirms.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 7
lastmod: 2026-12-14
---

*The key in the glass box on the wall.*

## Definition

A break-glass card is a printed code that opens one page of one app for whoever scans it.

## Stations

- Badge
- Door

## Allowed

- A card opens its page with the User role, or with a role that the app reserves for cards.
- A sysadmin can test a card by scanning it, and a test scan opens nothing.

## Limits

- A card has no expiry date, and works until a sysadmin withdraws or replaces it.
- A scan only gives access once the person confirms on the page.
- A card only grants access to its specified app.
- A card opens nothing in an app that uses teams or needs an approved passkey.
- Access from a card lasts 8 hours by default and 12 hours at most, and cannot be renewed.
- Interlock only gives access from a card after writing the use to the log.

## Ends when

- A sysadmin withdraws or replaces the card, which ends any access already given from that card at once.
- The time allowed for the access runs out.

## The pages must show

- Whether the card has been tested.
- How often the card has been used recently.
- The access that the card has open now, with the time left.

## Easily mistaken

A lost card keeps working until a sysadmin withdraws it.

## Today

- Interlock counts no uses, so one card can be scanned many times. No test scans one card twice, so repeated use is not listed as a rule.
- A sysadmin can still make a card for an app that uses teams or needs an approved passkey, where the card opens nothing.

## Evidence

```text
status built
can 1: code internal/server/admin_card_new.go handleAdminBreakCreate; code internal/roles/resolve.go Held; test TestCardRoleCardReachesOnlyItsRole; test TestUserCardBehavesAsBefore
can 2: code internal/server/card_scan.go handleBreakGlassScan; test TestAdminScanIsATest
never 1: code internal/server/breakglass.go activeCard; test TestBreakGlassLifecycle; test TestBreakGlassRevokedDenied
never 2: code internal/server/card_scan.go handleBreakGlassScan; test TestBreakGlassScanAsksBeforeGranting
never 3: code internal/roles/resolve.go Held; test TestCardInAnotherAppIsAnAnonymousVisitor
never 4: code internal/policy/policy.go Decide; code internal/policy/policy.go inTeam; test TestCardAndNetworkGetNoTeam; test TestPkReviewCardNeverAdmittedEvenWithTheMark
never 5: code internal/server/admin_settings.go effectiveSettings; code internal/session/session.go NeedsRenew; test TestBreakGlassTTLCapped; test TestBreakGlassSessionNotRenewed
never 6: code internal/server/breakglass.go grantBreakGlass; test TestBreakGlassGrantsAndLogs
ends 1: code internal/server/admin_card_page.go handleAdminBreakRevoke; code internal/server/admin_card_page.go handleAdminBreakRemint; test TestRevokingACardEndsItsSessions
ends 2: code internal/server/admin_settings.go effectiveSettings; test TestAppSettingsOverrideBreakGlassTTL; test TestBreakGlassTTLCapped
number 8 hour: internal/config/config.go BREAKGLASS_SESSION_TTL
number 12 hour: internal/server/admin_settings.go maxBreakGlassTTL
```
