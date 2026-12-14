---
title: Team
summary: A group of people in one organisation whose members hold roles of the team's own and see only the team's records, as decided, and what is built today.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 8
lastmod: 2026-12-14
---

*The team whose room a person works in today, with its own filing cabinet.*

## Definition

A team is a part of one organisation, led by a team lead, whose members hold roles in that team and see only that team's records in every app that opts in.

## Stations

- Team
- Role

## Allowed

- A person can belong to several teams, and chooses which one to work in.
- A person holds roles separately in each team.
- A membership can have an end date.

## Limits

- In an app that uses teams, roles are only held inside a team. Trusted organisations, lists, guests, networks and cards give nothing there.
- Only a member of a team can be given a role in it.
- A closed team's identifier cannot be used again.
- The app only learns the team from Interlock's signed note, not from the person's browser.

## Ends when

- A sysadmin removes the member, the membership's end date passes, or a sysadmin closes the team. Closing a team removes every member and role at once.
- A team role goes unused for 180 days. Interlock sends a notice 14 days before removing it.

## The pages must show

- For each team: its members, and how many of them hold a role.
- On a person's page: the team that the person is working in.

## Easily mistaken

A team is not a list. A member can do nothing in a team until given a role in it.

## Today

- The decided model is in [the teams design document](../teams.md). The definition above states that model. The rules above are the ones that the code enforces today and the decided model keeps.
- Today only sysadmins manage teams, and a team has no lead. The decided model gives each team a lead to manage it.
- Today a team belongs to one app. In the decided model a team belongs to the organisation and is the same team in every app that opts in.

## Evidence

```text
status built
can 1: code internal/policy/policy.go inTeam; test TestMemberOfTwoNeverGetsTheOthersRoles; test TestChoiceIsCheckedAtEveryRequest
can 2: code internal/roles/resolve.go TeamHeld; test TestTeamHeldIsIsolated; test TestRemovingRoleInOneTeamLeavesTheOther
can 3: code internal/store/teams.go PutTeamMember; code internal/roles/resolve.go MemberOf; test TestUntilEndsTeamWithin15s
never 1: code internal/roles/resolve.go Held; code internal/policy/policy.go inTeam; test TestAppWideSourcesGiveNothingInTeamApp; test TestCardAndNetworkGetNoTeam; test TestAppWideGrantRefusedInTeamApp
never 2: code internal/store/teams.go GiveTeamRole; test TestTeamStoreIsolation
never 3: code internal/store/teams.go CreateTeam; test TestRetiredIdNotReusable
never 4: code internal/server/admission.go admitSession; test TestNoRequestSetsATeam; test TestForgedChoiceIsRefused
ends 1: code internal/store/teams.go RetireTeam; code internal/store/teams.go RemoveTeamMember; test TestTeamStoreIsolation; test TestTeamRemovalSurvivesARestore; test TestRemovedMemberLosesTeamAtNextRequest; test TestUntilEndsTeamWithin15s
ends 2: code internal/server/team_review.go reviewTeamRoles; test TestTeamReviewClockPerTeam; test TestRemoveUnusedTeamRolesKeepsARegivenRole
number 180 day: internal/config/config.go DefaultAccessReviewUnused
number 14 day: internal/config/config.go DefaultAccessReviewNotice
```
