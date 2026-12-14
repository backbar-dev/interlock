---
title: The concept register
summary: Twelve sheets, one for each thing a sysadmin meets, in one fixed layout, with a check that fails when the code and a sheet disagree.
status: live
contact: The platform's owner
decided-by: The platform's owner
weight: 12
lastmod: 2026-12-14
---

The owner approved the twelve sheets on 14 December 2026. Each sheet says what one thing in Interlock is, what that thing can and can never do, when that thing ends and what the administration pages must show for it. The sheets are the register of Interlock's concepts, and a page that disagrees with its sheet is the page to correct.

## The sheets

- [Trusted organisation](trusted-organisation.md) is a set of email domains whose people are staff.
- [List](list.md) is a named set of email addresses that can hold roles.
- [Individual access](individual-access.md) is one role in one app, given to one email address.
- [Invitation](invitation.md) is an emailed link that gives one person one role.
- [Guests](guests.md) are members of the public admitted to an app that has been opened to guests.
- [Network](network.md) is a range of network addresses admitted to an app without signing in.
- [Break-glass card](break-glass-card.md) is a printed code for emergency access to one page.
- [Team](team.md) is a part of an organisation whose members hold roles of the team's own.
- [Role and paths](role-and-paths.md) are the permissions an app declares and the pages each one opens.
- [Standing](standing.md) is stopping one person everywhere with one action, and standing is not built.
- [Sysadmin](sysadmin.md) is the person who runs Interlock.
- [Sign-in](sign-in.md) is one person signed in on one browser.

## Words the sheets use

The person who runs Interlock is the sysadmin. An app's own role is written with the app's name, as in "Administrator in Fellowship enquiries", so that the app's role is not taken for the sysadmin.

A person is staff when the person's email domain belongs to a trusted organisation that holds a role across a whole app, or when the person is a sysadmin. Anyone else who holds a role signs in as visiting.

The stages of admission are called stations, and a person passes the stations in order: Badge, Standing, Door, Team and Role. The hospital building is the only picture the sheets use. Standing is not built, and its sheet says so.

## The layout of a sheet

Every sheet has the same parts in the same order.

1. The picture is one line in italics.
2. Definition is one sentence.
3. Stations lists the stations the thing belongs to.
4. Allowed lists what the thing can do.
5. Limits lists what the thing is held to.
6. Ends when lists every way the thing comes to an end.
7. The pages must show lists what the administration pages show for the thing.
8. Easily mistaken gives the one mistake that people make most easily.
9. Today lists the differences between the sheet and what is built, and the rules that could not be verified. A sheet with no differences has no Today section.
10. Evidence ends the sheet, and Evidence is the only part that names files and functions.

Each rule is one plain sentence about one thing. A pronoun is used only where it can refer to nothing but the subject of its own sentence, and a limit is written as what the thing only does, as in "A card only grants access to its specified app".

## What the check holds

The check is `TestConceptRegisterHolds` in `security/asvs`, and the check reads the Evidence block of each sheet. The block begins with `status built` or `status not built`, and then holds one line for each rule and each number.

- A rule line has the form `can 1: code PATH FUNC; test NAME`. The first word is can, never or ends, and the number is the position of the rule in the rule's list. Each rule needs at least one function that enforces it and at least one test that proves it. These are the same `code` and `test` evidence items that the ASVS register uses, and the check asks the repository the same questions.
- A number line has the form `number 14 day: PATH NAME`. A number line names the Go constant, variable or setting default that the sheet's number comes from. The check reads the value from the source and fails when it differs from the sheet.
- A snippet line has the form `snippet PATH: TEXT`. The check fails when the file no longer contains the text. A snippet line stands behind a figure that a sheet states in words, such as a quarter.

The check fails when a named function or test no longer exists, when a rule has no evidence line, when a number in the sheet differs from the code, when a number in the sheet has no constant behind it, when a section is missing or out of order, and when a concept file is missing, or a thirteenth is added. A sheet may state a number only with a unit of minutes, hours, days or people, and a plain count in the code is taken to count that unit.

## What the check does not hold

A named test proves that a test of that name exists, and the reader of a sheet trusts the sheet's author that the test proves the rule. A rule that no existing test proves is moved to Today until one does. The check does not read the administration pages, so the lists under The pages must show, and the gaps in Today that concern pages, are held by review and not by the check.
