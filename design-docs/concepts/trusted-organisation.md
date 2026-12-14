---
title: Trusted organisation
summary: A set of email domains whose people sign in as staff, and what being staff does and does not give.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 1
lastmod: 2026-12-14
---

*The employer that credentials its own staff.*

## Definition

A trusted organisation is a set of email domains whose people are staff.

## Stations

- Badge
- Role

## Allowed

- A person at one of its domains signs in as staff, once the organisation holds a role across a whole app.
- A trusted organisation can hold any ordinary role in an app that does not use teams.

## Limits

- A webmail domain, such as gmail.com, cannot belong to a trusted organisation.
- A trusted organisation only makes people staff once it holds a role across a whole app. A role inside an app that uses teams does not count.
- A role given to a trusted organisation has no end date.

## Ends when

- A sysadmin removes the domain from the organisation, or takes the role from the organisation.
- A sysadmin deletes the organisation, which is only possible once it holds no roles.
- A person signed in through the organisation then stops being staff at their next request, and is signed out unless they hold a role another way.

## The pages must show

- Whether the organisation makes anyone staff yet, and through which role.
- How many people from the domain have signed in.

## Easily mistaken

Adding a domain does not let anyone sign in. The organisation must also hold a role.

## Today

- The pages say "Organisations", the records say "domain group", and the approved name is "trusted organisation".

## Evidence

```text
status built
can 1: code internal/server/app_roles_signin.go knownRoleChecked; code internal/server/app_roles.go staffFromGroups; test TestWhoIsStaff; test TestStaffSignIn
can 2: code internal/roles/resolve.go Held; test TestDomainGroupPages; test TestAppWideSourcesGiveNothingInTeamApp
never 1: code internal/store/roles.go AddGroupDomain; code internal/store/roles.go IsWebmailDomain; test TestGroupKindsAndDomainRules; test TestWebmailDomainsIncludeRegionalVariants
never 2: code internal/server/app_roles.go staffFromGroups; test TestUndeclaredAssignmentMakesNobodyStaff; test TestTeamAppGrantMakesNobodyStaff
never 3: code internal/store/roles.go checkAssignment; test TestRoleAssignments
ends 1: code internal/store/roles.go RemoveGroupDomain; code internal/store/roles.go ApplyRoleChanges; test TestDomainGroupChangesTheTierAtTheNextRequest
ends 2: code internal/store/sqlite_groups.go DeleteGroup; test TestDeleteGroupThatHoldsRolesIsRefused
ends 3: code internal/server/verify.go policyWithdrawn; code internal/server/verify.go renewalRole; test TestDomainGroupChangesTheTierAtTheNextRequest; test TestRevokedPrincipalNotRenewed
```
