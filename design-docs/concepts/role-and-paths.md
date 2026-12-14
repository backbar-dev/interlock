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

## What it is

A role is a named permission that an app declares, and the app also declares which role each of its pages needs.

## Stations

- Door
- Role

## It can

- Holding any ordinary role also opens the pages of the User role.

## It can never

- A sysadmin never changes roles or pages on the pages, because the app declares them.
- A role never opens another role's pages, because roles are not a ladder and a role opens only its own pages and the User pages.
- A role that an app no longer declares never admits anyone, even if someone still holds it.

## It ends when

- The app's author removes the role in a new release.

## The pages must show

- Each role with its pages, its holders and its reach, as the apps list shows them today.
- Each role written with the app's name, as in "Administrator in Fellowship enquiries", so that it is not taken for the sysadmin.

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
