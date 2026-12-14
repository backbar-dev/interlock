---
title: Invitation
summary: An emailed link that gives one person one role in one app once the person signs in with the invited address.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 4
lastmod: 2026-12-14
---

*A letter that becomes a named pass when the person brings the letter in.*

## Definition

An invitation is an emailed link that gives one person one role in one app, once the person signs in with the invited address.

## Stations

- Badge
- Role

## Allowed

- Any address can be invited, including a webmail address.
- The access can have an end date.

## Never allowed

- Opening the link never gives access, because the person must sign in with a code sent to the invited address.
- The link never works for a different address.
- An invitation never makes a person staff, and the person signs in as visiting.
- An invitation is never for a role reserved for cards, or for a role inside an app that uses teams.
- The link never works after 14 days.

## Ends when

- The person accepts, and the invitation becomes individual access.
- The link expires, the email cannot be delivered, a sysadmin withdraws the invitation, or a sysadmin sends the invitation again. Sending again ends the earlier link.

## The pages must show

- One of six states: waiting for a reply, not delivered, accepted, link expired, withdrawn or access ended.
- The time left on the link.

## Easily mistaken

Opening the link is not accepting, because nothing is given until the person signs in with the invited address.

## Today

- The invitations list has no search or filter.
- One form invites up to 100 people at once. The code enforces the limit, and no test covers the limit, so the register does not list the limit as a rule.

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
