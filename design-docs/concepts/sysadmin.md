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

## Limits

- Only the server's settings define who is a sysadmin. No role or page can.
- The administration pages only open after the second step, passed in the last 12 hours.
- Every change to who holds a role is recorded, and emailed once to the other sysadmins.

## Ends when

- The address is removed from the server's settings. The person stops being a sysadmin, at the latest, when their sign-in is next renewed.

## The pages must show

- Who the sysadmins are, and which sysadmins have an authenticator.

## Easily mistaken

An app's Administrator role does not make a person a sysadmin of Interlock.

## Today

- The pages and the code still say administrator where the register says sysadmin.
- Some changes are recorded without an email to the other sysadmins. A change to a list's members is one.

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
