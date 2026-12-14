---
title: Individual access
summary: One role in one app, given to one email address, with an optional end date.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 3
lastmod: 2026-12-14
---

*A named pass for one department, with a date on it.*

## What it is

Individual access is one role in one app, given to one email address.

## Stations

- Role

## It can

- The person can hold any ordinary role in an app that does not use teams.
- The access can have an end date.
- A person who is not staff signs in as visiting.

## It can never

- Individual access never makes a person staff.
- A role reserved for cards is never given to a person.
- In an app that uses teams, access is given inside a team and never across the whole app.

## It ends when

- The end date passes, and 7 days before that Interlock emails the person and the sysadmin who gave the access.
- A sysadmin takes the access away.
- By default, access that has not been used for 180 days is removed, once a notice has been sent 14 days before the removal.

## The pages must show

- The time left on the access, and the date it was last used.
- When unused access will be removed.
- Who gave the access, and whether it came from an invitation.

## Easily mistaken

Giving the same role again restarts the 180 days.

## Today

- The pages do not show beside each person that unused access will be removed, or when. The design review reported this, and the register does not check pages.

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
