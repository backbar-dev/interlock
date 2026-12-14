---
title: Team
summary: A group of people in one organisation whose members hold roles of the team's own and see only the team's records, as decided, and what is built today.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 8
lastmod: 2026-12-14
---

*The team whose room a person works in today, with the team's own filing cabinet.*

## Definition

A team is a part of one organisation whose members hold roles of the team's own and see only the team's records, led by a team lead, and a team means the same in every app that opts in.

## Stations

- Team
- Role

## Allowed

- A person can be a member of several teams, and chooses which team to work in.
- A person holds roles separately in each team.
- A membership can have an end date.

## Never allowed

- Nobody ever holds a role across the whole app in an app that uses teams, and trusted organisations, lists, guests, networks and cards give nothing there.
- A role is never given to a person who is not a member of the team.
- A closed team's identifier is never used again.
- The app never learns the team from the person's browser, only from Interlock's signed note.

## Ends when

- A sysadmin closes the team, which removes every member and role at once, or removes the member, or the membership's end date passes.
- A team role that has not been used for 180 days is removed, once a notice has been sent 14 days before the removal.

## The pages must show

- For each team: the members, and how many members hold a role.
- On a person's page: the team that the person is working in.

## Easily mistaken

A team is not a list, and a member can do nothing in the team until the member is given a role in the team.

## Today

- The decided model is in [the teams design document](../teams.md). The Team sheet states the decided model as the target, and the rules above are the rules that the code enforces today and the decided model keeps.
- Today only sysadmins manage teams, and a team has no lead. The decided model gives each team a lead who manages the team.
- Today a team belongs to one app, and the team's record is keyed by the app and the team. The decided model makes a team belong to the organisation and mean the same in every app that opts in.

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
