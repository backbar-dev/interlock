---
title: Individual access
summary: One role in one app, given to one email address, with an optional end date.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 3
lastmod: 2026-12-14
---

*A dated pass, in one person's name, for one department.*

## Definition

Individual access is one role in one app, given to one email address.

## Stations

- Role

## Allowed

- The person can hold any ordinary role in an app that does not use teams.
- The access can have an end date.
- A person who is not staff signs in as visiting.

## Limits

- Individual access does not make a person staff.
- A role reserved for cards cannot be given to a person.
- In an app that uses teams, access is only given inside a team.

## Ends when

- The end date passes. Interlock emails the person, and the sysadmin who gave the access, 7 days before.
- A sysadmin takes the access away.
- The access goes unused for 180 days. Interlock sends a notice 14 days before removing it. Both periods are defaults.

## The pages must show

- The time left, and the date of last use.
- When unused access will be removed.
- Who gave the access, and whether an invitation gave it.

## Easily mistaken

Giving the same role again restarts the 180 days.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Held; test TestEndedPersonHoldsNothing; test TestAppWideGrantRefusedInTeamApp
can 2: code internal/store/roles.go checkAssignment; code internal/store/roles.go insertAssignment; test TestRoleAssignments
can 3: code internal/server/app_roles_signin.go loginRole; test TestRoleOnlyPersonIsAMember
never 1: code internal/server/app_roles_signin.go knownRoleChecked; test TestWhoIsStaff; test TestRoleOnlyPersonIsAMember
never 2: code internal/roles/resolve.go Held; code internal/server/admin_give.go giveFlowRefusal; test TestCardRoleCannotBeGiven
never 3: code internal/roles/resolve.go Held; test TestAppWideGrantRefusedInTeamApp; test TestAppWideSourcesGiveNothingInTeamApp
ends 1: code internal/server/reminders.go sendReminders; code internal/roles/resolve.go current; test TestRemindersSentOnce; test TestReminderSentOnce; test TestEndedPersonHoldsNothing
ends 2: code internal/store/roles.go ApplyRoleChanges; test TestSaveIsAtomicAuditedAndEmailedOnce; test TestApplyRoleChangesIsAllOrNothing
ends 3: code internal/server/access_review.go reviewGrants; code internal/server/access_review.go removeUnused; code internal/server/access_review.go unusedDue; code internal/config/config.go accessReview; test TestUnusedRoleNoticeThenRemoval; test TestRemovalWaitsForTheWholeNotice; test TestAccessReviewSettings
mistaken 1: code internal/store/roles.go insertAssignment; test TestGivingAgainResetsTheClock
number 7 day: internal/server/reminders.go reminderLead
number 180 day: internal/config/config.go DefaultAccessReviewUnused
number 14 day: internal/config/config.go DefaultAccessReviewNotice
```
