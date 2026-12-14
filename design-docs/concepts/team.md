---
title: Team
summary: A group of people in one organisation whose members hold their own roles and see only their own records, as decided, and what is built today.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 8
lastmod: 2026-12-14
---

*The team whose room a person works in today, with the team's own filing cabinet.*

## What it is

A team is a part of one organisation whose members hold their own roles and see only their own records, led by a team lead, and a team means the same in every app that opts in.

## Stations

- Team
- Role

## It can

- A person can be a member of several teams, and chooses which team to work in.
- A person holds roles separately in each team.
- A membership can have an end date.

## It can never

- In an app that uses teams, nobody holds a role across the whole app, and trusted organisations, lists, guests, networks and cards give nothing there.
- A role is given only to a person who is already a member of the team.
- Closing a team removes every member and role at once.
- A closed team's identifier is never used again.
- The app learns the team only from Interlock's signed note, never from the person's browser.

## It ends when

- A sysadmin closes the team or removes the member, or the membership's end date passes.
- A team role that has not been used for 180 days is removed, once a notice has been sent 14 days before the removal.

## The pages must show

- For each team: its members, and how many of them hold a role.
- On a person's page: the team that the person is working in.

## Easily mistaken

A team is not a list, and a member can do nothing in the team until the member is given a role in it.

## Today

- The decided model is in [the teams design document](../teams.md). This sheet states it as the target, and the rules above are those that the code enforces today and the decided model keeps.
- Today only sysadmins manage teams, and a team has no lead. The decided model gives each team a lead who manages it.
- Today a team belongs to one app, and its record is keyed by the app and the team. The decided model makes a team belong to the organisation and mean the same in every app that opts in.

## Evidence

```text
status built
can 1: code internal/policy/policy.go inTeam; test TestMemberOfTwoNeverGetsTheOthersRoles; test TestChoiceIsCheckedAtEveryRequest
can 2: code internal/roles/resolve.go TeamHeld; test TestTeamHeldIsIsolated; test TestRemovingRoleInOneTeamLeavesTheOther
can 3: code internal/store/teams.go PutTeamMember; code internal/roles/resolve.go MemberOf; test TestUntilEndsTeamWithin15s
never 1: code internal/roles/resolve.go Held; code internal/policy/policy.go inTeam; test TestAppWideSourcesGiveNothingInTeamApp; test TestCardAndNetworkGetNoTeam; test TestAppWideGrantRefusedInTeamApp
never 2: code internal/store/teams.go GiveTeamRole; test TestTeamStoreIsolation
never 3: code internal/store/teams.go RetireTeam; test TestTeamStoreIsolation; test TestTeamRemovalSurvivesARestore
never 4: code internal/store/teams.go CreateTeam; test TestRetiredIdNotReusable
never 5: code internal/server/admission.go admitSession; test TestNoRequestSetsATeam; test TestForgedChoiceIsRefused
ends 1: code internal/store/teams.go RetireTeam; code internal/store/teams.go RemoveTeamMember; test TestRemovedMemberLosesTeamAtNextRequest; test TestUntilEndsTeamWithin15s
ends 2: code internal/server/team_review.go reviewTeamRoles; test TestTeamReviewClockPerTeam; test TestRemoveUnusedTeamRolesKeepsARegivenRole
number 180 day: internal/config/config.go DefaultAccessReviewUnused
number 14 day: internal/config/config.go DefaultAccessReviewNotice
```
