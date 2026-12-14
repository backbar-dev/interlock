---
title: Invitation
summary: An emailed link that gives one person one role in one app once the person signs in with the invited address.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 4
lastmod: 2026-12-14
---

*A letter that becomes a named pass once the person brings it in.*

## Definition

An invitation is an emailed link that gives one person one role in one app, once the person signs in with the invited address.

## Stations

- Badge
- Role

## Allowed

- Any address can be invited, including a webmail address.
- The access can have an end date.

## Limits

- The link only gives access once the person signs in with a code sent to the invited address.
- The link only works for the invited address.
- An invited person signs in as visiting, not as staff.
- An invitation cannot give a role reserved for cards, or a role in an app that uses teams.
- The link works for 14 days.

## Ends when

- The person accepts, and the invitation becomes individual access.
- The link expires, the email cannot be delivered, or a sysadmin withdraws the invitation. Sending an invitation again also ends the earlier link.

## The pages must show

- One of six states: waiting for a reply, not delivered, accepted, link expired, withdrawn or access ended.
- The time left on the link.

## Easily mistaken

Opening the link does not accept the invitation. Nothing is given until the person signs in with the invited address.

## Today

- The invitations list has no search or filter.
- One form invites up to 100 people at once. No test covers this limit, so it is not listed as a rule.

## Evidence

```text
status built
can 1: code internal/server/admin_invite_send.go planInvites; test TestInvitationCheckStep
can 2: code internal/server/admin_invite_send.go planInvites; test TestInvitationLifecycle; test TestAcceptingKeepsTheLaterEnd
never 1: code internal/server/invite_public.go handleInviteLink; code internal/server/invite_public.go acceptInvite; test TestOpenInvitationSignsInOnlyThroughItsCodeStep; test TestInvitationAcceptedByLinkAndCode
never 2: code internal/store/invitations.go AcceptInvitation; test TestInvitationLinkWrongAddress
never 3: code internal/server/app_roles_signin.go knownRoleChecked; code internal/server/app_roles_signin.go loginRole; test TestInviteeIsAMember
never 4: code internal/server/invite_public.go acceptInvite; test TestCardRoleInvitationGivesNothing; test TestTeamInvitationIsNotAccepted
never 5: code internal/store/invitations.go Open; test TestExpiredInvitation; test TestInvitationWithdrawnOrExpiredCannotBeAccepted
ends 1: code internal/store/invitations.go AcceptInvitation; test TestInvitationLifecycle; test TestInvitationAcceptedByLinkAndCode
ends 2: code internal/store/invitations.go Open; test TestExpiredInvitation; test TestFailedDeliveryClosesTheInvitation; test TestResendAndWithdrawEndTheOldLink
number 100 people: internal/server/admin_invites.go maxInviteBatch
number 14 day: internal/server/admin_invites.go inviteTTL
```
