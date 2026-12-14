---
title: Sysadmin
summary: The person who runs Interlock: an address named in the server's settings who signs in and then passes a second step.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 11
lastmod: 2026-12-14
---

*The credentialing office.*

## Definition

A sysadmin is an email address named in the server's settings, who signs in and then passes a second step.

## Stations

- Badge

## Allowed

- A sysadmin can change everything on the administration pages.

## Never allowed

- No role and no page makes a sysadmin, because only the server's settings do.
- The administration pages are never opened without the second step, passed in the last 12 hours.
- A change to who holds a role is never made without a record, and the other sysadmins are emailed once.

## Ends when

- The address is removed from the server's settings, and the person loses the sysadmin tier at the latest when the sign-in is next renewed.

## The pages must show

- Who the sysadmins are, and which sysadmins have an authenticator.

## Easily mistaken

An app's Administrator role does not make a person a sysadmin of Interlock.

## Today

- The pages and the code still use the word administrator for the sysadmin. The register says sysadmin, and no string was changed.
- Not every kind of change emails the other sysadmins. A change to the members of a list, for example, is recorded and not emailed.

## Evidence

```text
status built
can 1: code internal/server/admin.go requireAdmin; test TestAdminRequiresAdminGroup
never 1: code internal/authz/authz.go Role; code internal/server/verify.go isAdminSession; test TestDemotedAdminLosesAdminGroupAtRenewal; test TestGuestNeverAdmin
never 2: code internal/server/admin_step.go adminStepFresh; code internal/config/build_standard.go checkBuild; test TestAdminsWithoutTOTPAreRefused; test TestReviewLegacyAdminCookies; test TestAdminDoorNeedsTokenAndSession
never 3: code internal/server/admin_app_review.go emailOtherAdmins; code internal/server/admin.go auditAdmin; test TestSaveIsAtomicAuditedAndEmailedOnce; test TestAdminActionsAreAudited
ends 1: code internal/server/admin.go requireAdmin; test TestDemotedAdminLosesAdminGroupAtRenewal; test TestAdminRequiresAdminGroup
number 12 hour: internal/server/admin_step.go adminStepMaxAge
```
