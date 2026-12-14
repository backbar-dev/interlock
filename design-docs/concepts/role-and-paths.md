---
title: Role and paths
summary: A named permission that an app declares, and the pages that each role opens.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 9
lastmod: 2026-12-14
---

*Scope of practice.*

## Definition

A role is a named permission that an app declares, and the app also declares which role each of the app's pages needs.

## Stations

- Door
- Role

## Allowed

- Holding any ordinary role also opens the pages of the User role.

## Never allowed

- A sysadmin never changes roles or paths on the administration pages, because the app declares the roles and the paths.
- A role never opens another role's pages, because roles are not a ladder: a role opens only that role's pages and the User pages.
- A role that an app no longer declares never admits anyone, even if someone still holds the role.

## Ends when

- The app's author removes the role in a new release.

## The pages must show

- Each role with the role's pages, holders and reach, as the apps list shows today.
- Each role written with the app's name, as in "Administrator in Fellowship enquiries", so that the app's role is not taken for the sysadmin.

## Easily mistaken

The User role means two things today: permission to come in, and the lowest role.

## Today

- The owner approved separating permission to enter from roles. That is not built.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Admits; test TestAdmitsLadder; test TestOrdinaryRolesReachCardRolePaths
never 1: code internal/roles/manifest.go ParseManifest; test TestSaveRefusesForgedChanges; test TestManifestUnreadableOrEmptyRefusesStart
never 2: code internal/roles/resolve.go Admits; test TestAdmitsLadder
never 3: code internal/policy/policy.go DeclaredOnly; test TestUndeclaredRoleNeitherAdmitsNorIsSent
ends 1: code internal/policy/policy.go DeclaredOnly; test TestUndeclaredRoleNeitherAdmitsNorIsSent; test TestLeftoverRolesShownAndRemovable
```
