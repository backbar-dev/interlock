---
title: List
summary: A named list of email addresses that can hold roles, kept by hand or filled from a feed.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 2
lastmod: 2026-12-14
---

*A roster pinned to a department door.*

## Definition

A list is a named set of email addresses that can hold roles.

## Stations

- Role

## Allowed

- A list can hold a role in any app that does not use teams.
- A list can include other lists.
- A list can be kept by hand or filled from a feed.
- A person on a list who is not staff signs in as visiting.

## Never allowed

- A list that holds any role above User never accepts an outside address, which is refused or left out.
- A list filled from a feed is never edited by hand.
- A feed change that adds or removes more than a quarter of a list, allowing a few members in a small list, is never applied until a sysadmin accepts the change or the wait set in the server's settings has passed.
- A role given to a list never has an end date.

## Ends when

- A sysadmin removes the person from the list, or takes the role from the list.
- A list can be deleted only after the list's roles have been taken.

## The pages must show

- A staff-only mark on the list, with the role that causes the mark.
- For a list filled from a feed: when the feed was last read, and whether a change is being held.

## Easily mistaken

Putting an outside person on a list that holds a role above User does not give that person the role.

## Today

- The approval that lets an app read a list is made on a separate page from the list.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Held; test TestVerifyGuestRoles; test TestAppWideSourcesGiveNothingInTeamApp
can 2: code internal/store/sqlite_groups.go AddGroupInclude; test TestGroupsForEmailFollowsIncludes; test TestIncludedGroupAdmitsThroughGate
can 3: code internal/server/group_feeds.go syncFeed; test TestBulkAddShowsConfirmationThenAddsTicked; test TestFeedSyncCreatesAndUpdatesGroup
can 4: code internal/server/app_roles_signin.go loginRole; test TestRoleOnlyPersonIsAMember; test TestListAssignmentIgnoresTierToken
never 1: code internal/server/breakglass_targets.go staffOnlyByRoles; code internal/server/breakglass_targets.go withoutStaffOnlyListsForOutsider; code internal/server/breakglass_targets.go refusedTargets; test TestOutsiderIsNeverAMemberOfAStaffOnlyList; test TestGuestMembershipRefusedForAppRoleGroup
never 2: code internal/server/breakglass_targets.go refusedTargets; test TestFeedGroupTakesNoHandAddedMember; test TestSyncedGroupIsReadOnlyOnAdminPages
never 3: code internal/server/group_feeds.go feedHoldAdds; code internal/server/group_feeds.go feedHoldRemoves; code internal/server/group_feeds.go feedHoldDrift; test TestFeedLargeChangesAreHeldUntilAccepted; test TestFeedGrowthIsHeld; test TestHeldChangeWaitsForAnAdministratorByDefault
never 4: code internal/store/roles.go checkAssignment; test TestRoleAssignments
ends 1: code internal/store/sqlite_groups.go RemoveGroupMember; code internal/store/roles.go ApplyRoleChanges; test TestGroupRemovalTakesEffectAtOnce
ends 2: code internal/store/sqlite_groups.go DeleteGroup; test TestDeleteGroupThatHoldsRolesIsRefused
snippet internal/server/group_feeds.go: current/4
```
