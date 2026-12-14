---
title: Break-glass card
summary: A printed code that opens one page of one app for whoever scans it and confirms.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 7
lastmod: 2026-12-14
---

*The key in the glass box on the wall.*

## What it is

A break-glass card is a printed code that opens one page of one app for whoever scans it.

## Stations

- Badge
- Door

## It can

- A card opens its page with the User role, or with a role that the app reserves for cards.
- A sysadmin can scan a card to test it, which opens nothing.

## It can never

- A card has no expiry date, and only withdrawing or replacing the card stops it.
- Looking at the code gives nothing, because the person must confirm on the page.
- A card never opens anything outside its own app.
- In an app that uses teams, or that needs an approved passkey, a card opens nothing.
- Access from a card lasts 8 hours by default and never more than 12 hours, and is never renewed.
- Every use is written to the log before the access is given.

## It ends when

- A sysadmin withdraws or replaces the card, and the access that the card has already given ends at once.
- The time allowed for the access runs out.

## The pages must show

- Whether the card has been tested.
- How often the card has been used recently.
- The access that the card has open now, with the time left.

## Easily mistaken

A lost card stays good until a sysadmin withdraws it.

## Today

- The code counts no uses of a card, so a card can be scanned many times, but no test scans one card twice, so the register does not list that as a rule.
- A card can be made for an app that uses teams or that needs an approved passkey, but it opens nothing there. The draft sheet said that such an app never has cards.
- The design review reported that the list of cards does not show the access that a card has open now. The register does not check pages.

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
