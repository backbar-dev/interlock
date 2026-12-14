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

- Anyone on the network can use the pages that the app gives to the app's User role.

## Never allowed

- A network never holds a role above User.
- A network never identifies anyone, so the app is sent no name.
- A network is never admitted to an app that needs an approved passkey, or to a page that needs a named person.
- The addresses of a network are set when the server is deployed, and never on the pages.

## Ends when

- A sysadmin takes the role from the network.

## The pages must show

- The amber network token on the app.
- On a person's page, words saying that the access holds only while the person is on the network.

## Easily mistaken

A network includes every device connected to the network, and those devices can include guest wifi.

## Today

- A network removed from the server's settings gives nothing, because no address then falls inside the network. No test covers that case, so the register does not list the case as a rule.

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
