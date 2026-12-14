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

A sign-in is one person signed in on one browser, called a session in the records.

## Stations

- Badge

## Allowed

- A sign-in lasts 1 hour and is renewed while in use.
- A sign-in made with "remember me" stays valid for 24 hours between uses.

## Limits

- A sign-in lasts 7 days at most by default, however often it is renewed.
- A sign-in ends at the next request once the last role behind it is taken, or the passkey or card behind it is removed.
- Access from a card cannot be renewed.

## Ends when

- The person signs out, the time runs out, or a sysadmin ends the sign-in.

## The pages must show

- The device, how the person signed in, and the time left.

## Easily mistaken

A person whose sign-in has been ended can sign in again. Only a suspension stops that.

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
