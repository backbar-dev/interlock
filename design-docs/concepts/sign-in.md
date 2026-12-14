---
title: Sign-in
summary: One person signed in on one browser, which the records call a session.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 12
lastmod: 2026-12-14
---

*One visit, from walking in to walking out.*

## Definition

A sign-in is one person signed in on one browser, and the records call a sign-in a session.

## Stations

- Badge

## Allowed

- A sign-in lasts 1 hour and is renewed while in use.
- A sign-in made with "remember me" stays valid for 24 hours between uses.

## Never allowed

- By default a sign-in never lasts more than 7 days in all, however often the sign-in is renewed.
- A sign-in never outlives the reason for the sign-in: when the last role that let the person sign in is taken, or the passkey or card behind the sign-in is removed, the sign-in ends at the next request.
- Access from a card is never renewed.

## Ends when

- The person signs out, the time runs out, or a sysadmin ends the sign-in.

## The pages must show

- The device, how the person signed in, and the time left.

## Easily mistaken

Ending a sign-in does not stop the person signing in again.

## Evidence

```text
status built
can 1: code internal/session/session.go NeedsRenew; code internal/server/sessions.go expiry; test TestSessionDefaults; test TestSessionLifecycle
can 2: code internal/server/signin_code.go completeLogin; test TestSessionDefaults; test TestRememberMeExtendsCookie
never 1: code internal/server/sessions.go expiry; code internal/server/sessions.go sessionLive; test TestSessionMaxAge; test TestSessionDefaults
never 2: code internal/server/verify.go policyWithdrawn; code internal/server/sessions_end.go revokeAnd; test TestRevokedPrincipalNotRenewed; test TestPkReviewRemovingTheVerifiedPasskeyEndsItsSession; test TestRevokingACardEndsItsSessions
never 3: code internal/session/session.go NeedsRenew; test TestBreakGlassSessionNotRenewed
ends 1: code internal/server/admin.go handleAdminEndSessions; code internal/server/sessions.go sessionLive; test TestSignOutEndsTheSessionNotOnlyTheCookie; test TestAdminSignsAPersonOutEverywhere; test TestSessionMaxAge
number 1 hour: internal/config/config.go SESSION_TTL
number 24 hour: internal/config/config.go SESSION_REMEMBER_TTL
number 7 day: internal/config/config.go defaultMaxAge
```
