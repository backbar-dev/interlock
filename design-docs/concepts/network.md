---
title: Network
summary: A named range of network addresses whose requests are admitted to an app without signing in.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 6
lastmod: 2026-12-14
---

*People already inside the building, whom nobody has identified.*

## Definition

A network is a named range of network addresses whose requests are admitted to an app without signing in.

## Stations

- Door

## Allowed

- Anyone on the network can use the pages of the app's User role.

## Limits

- A network only ever holds the User role.
- A network identifies nobody, so the app is sent no name.
- A network is not admitted to an app that needs an approved passkey, or to a page that needs a named person.
- A network's addresses are only set when the server is deployed.

## Ends when

- A sysadmin takes the role from the network.

## The pages must show

- The amber network token on the app.
- On a person's page, words saying that the access holds only while the person is on the network.

## Easily mistaken

A network covers every device connected to it, which can include guest wifi.

## Today

- A network removed from the server's settings admits nobody. No test covers this, so it is not listed as a rule.

## Evidence

```text
status built
can 1: code internal/roles/resolve.go Held; code internal/roles/resolve.go inNetwork; test TestRoleGuardNetworkWithoutSession
never 1: code internal/store/roles.go checkAssignment; code internal/roles/resolve.go Honoured; test TestNetworkAndGuestsHoldOnlyTheUserRole; test TestNetworkAndGuestsIgnoredOnOtherRoles
never 2: code internal/policy/policy.go byNetwork; test TestRoleGuardNetworkWithoutSession; test TestAssertionForAPersonAndANetwork
never 3: code internal/policy/policy.go byNetwork; code internal/policy/policy.go heldBySession; test TestPkReviewNoSessionNeverAdmittedByNetwork; test TestPersonGuardIsNotAnsweredByANetwork
never 4: code internal/config/parse.go ParseNetworkRanges; test TestParseNetworkRanges
ends 1: code internal/store/roles.go ApplyRoleChanges; test TestApplyRoleChangesIsAllOrNothing
```
