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

A role is a named permission that an app declares, along with the role each of its pages needs.

## Stations

- Door
- Role

## Allowed

- Holding any ordinary role also opens the pages of the User role.

## Limits

- Only the app declares roles and paths. A sysadmin cannot change them.
- A role only opens its own pages and the User pages. A senior role does not include the pages of a junior role.
- A role that the app no longer declares admits nobody, whoever still holds it.

## Ends when

- The app's author removes the role in a new release.

## The pages must show

- Each role with its pages, holders and reach, as the apps list shows today.
- Each role written with the app's name, as in "Administrator in Fellowship enquiries", so that nobody takes the app's role for the sysadmin.

## Easily mistaken

The User role means two things today: permission to come in, and the lowest role.

## Today

- The owner approved separating permission to enter from roles. The separation is not built.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Admits; test TestAdmitsLadder; test TestOrdinaryRolesReachCardRolePaths
never 1: code internal/roles/manifest.go ParseManifest; test TestSaveRefusesForgedChanges; test TestManifestUnreadableOrEmptyRefusesStart
never 2: code internal/roles/resolve.go Admits; test TestAdmitsLadder
never 3: code internal/policy/policy.go DeclaredOnly; test TestUndeclaredRoleNeitherAdmitsNorIsSent
ends 1: code internal/policy/policy.go DeclaredOnly; test TestUndeclaredRoleNeitherAdmitsNorIsSent; test TestLeftoverRolesShownAndRemovable
```
