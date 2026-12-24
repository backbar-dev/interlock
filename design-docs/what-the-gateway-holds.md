---
title: What the gateway holds
summary: The records in the gateway's database, how each is protected, how long it is kept, and what a stolen copy would reveal.
weight: 6
lastmod: 2026-12-23
---

## The records

The gateway keeps everything in one database file. It holds no passwords.

| Record | Holds | Protected by | Kept for |
|---|---|---|---|
| Sign-in codes | A keyed hash of each code, its expiry and its count of wrong guesses | The hash, which cannot be reversed without the gateway's key | Until used or expired |
| Authenticator secrets | Each sysadmin's secret | Encryption | Until removed |
| Role assignments | Each app role and who it is given to: a domain group, a list, a person with any end date, the organisation's network or guests | Access to the admin pages | Until removed |
| Invitations | The address, app, role, end date and message of each invitation, and a hash of its link's token | The hash, from which the link cannot be rebuilt | Indefinitely, with the date it was accepted or withdrawn |
| Break-glass cards | Each card's location, note, app and page (or, for an older card, its group), design and code | A hash for looking the code up, and an encrypted copy for reprinting the card | Indefinitely, since a withdrawn card stays on record |
| Break-glass scans | The card, network address, browser and time of each scan | Access to the admin pages | Indefinitely |
| Passkeys | Each passkey's public key, account ID, label, and the dates it was added and last used | Nothing further is needed, since a public key cannot sign anyone in | Until removed |
| Groups | Each domain group's domains and organisation name, and each list's members and any feed it is filled from | Access to the admin pages | Until removed |
| Suspensions | Each email address whose access is suspended (with any +tag removed), the sysadmin who suspended it and when | Access to the admin pages | Until a sysadmin restores access |
| Emails about a restore | The address, wording and number of attempts of each email that has not been sent | Access to the admin pages | Until sent, and at most 30 days |
| Removals still owed after a restore | Each removal that the gateway could not repeat, with the address, list, role or hash it names | Nothing further | Until the removal is made |
| Accepted gaps in the record of removals | The name of each gap that an administrator accepted, and when | Nothing further is needed, since a name holds no personal details | Indefinitely |
| Sessions | Each session's address, kind, lists, admin step, the passkey or card behind it, when it signed in, was renewed and was last used, its expiry, a summary of the browser, and a hash of its cookie's token | The hash, from which the cookie cannot be rebuilt | Until the session ends, and at most an hour past its expiry |
| Sign-in log | Address, network address, browser, step and outcome of each attempt | Access to the admin pages | One year |
| Access log | Address, tool and hour, one row for each combination | Access to the admin pages | One year |
| List reads | Which app read which list's members, from which address, in each hour, and the approvals that allow it | Access to the admin pages | One year for the reads, and until withdrawn for the approvals |
| Admin audit | Who changed what on the admin pages, when, and from where | Access to the admin pages | One year |
| Card designs and settings | Logos, card colours, wording and sizes, and notification settings | Access to the admin pages | Until changed |

## Encryption at rest

The two secrets that must be read back, sysadmins' authenticator secrets
and the cards' codes, are encrypted with AES-256-GCM. A stolen database file
reveals neither without the key, which is held in the server's settings and
not in the file.

The encryption key, `DATA_ENCRYPTION_KEY`, is a separate setting from the key
that signs the gateway's short-lived cookies, such as a sign-in in progress,
and the gateway refuses to start without it. Changing the signing key
therefore leaves the stored secrets readable.

## What a stolen copy would reveal

A copy of the database without the server's settings would reveal the
addresses of people who have signed in, who holds each role, the members of
each list, the addresses invited, the logs and the card designs. It would not
reveal a live sign-in code, an authenticator secret, a card's code or an
invitation's link, and it could not be used as a session, because it holds
only a hash of each session's token.

## Backups and the server's logs

The database file belongs in the server's own backups, encrypted and kept off
the server. The restore guard's volume does not: the gateway keeps there a
generation that it compares with the database's at each start, and a record
of every removal of a passkey, card, authenticator, role or list membership,
and of every suspension of an address's access.
When the gateway finds that its database has been restored from a backup, it
signs everyone out, cancels every code and open invitation, repeats the
removals made since the backup, and emails the sysadmins. If an email cannot
be sent, the gateway keeps it and tries again for three days, and its Home page
says that the email has not been sent. If the mail server takes the email three
times without confirming it, the gateway stops trying, and its Home page says
that it cannot tell whether the email arrived. The record's
lines are sealed, and the platform copies them off the server with its logs,
so that a rebuilt host can repeat them too; the email says how far the copy
reached, and asks the sysadmins to repeat any removal made after then.

## Going back to an earlier release

Each image carries the label `run.backbar.data`, which identifies how that
release stores its data. When a new image and the running one have the same
label, a server may update by itself and return to the earlier release by
itself. When the labels differ, the update waits for a person.

The label is the digest of `deploy/data.json`, or of `deploy/data-demo.json`
for the demonstration build. `scripts/regen.sh` generates both files, and the
image's build fails when either the file or the label is out of date. The file
holds the following:

- every table, index, trigger and view of an empty database after a start, and
  the database's settings
- each statement that can write which a start runs while it opens an old
  database, in order and with its arguments, for each schema version that it
  accepts; the old database has no rows
- the fixed values a column may hold, and the log entries that a query reads
  to decide something
- one row of each table, as the store and the server write it from fixed input,
  with each sealed value opened
- a sample of each hash and seal
- the answers to a few fixed questions about how the server reads what is
  stored, such as whether a role with an end date of zero is in force, and
  whether the check after a restore passes when the record has a gap
- the files on the restore guard's volume, and one opened line of the record
  for each kind of removal
- the changes in meaning that an author has listed

A change to any of these changes the label. The build also fails in these
cases:

- A new table has no sample row, or a new kind of removal has no sample line.
- A constant of the store, session or passkey package has not been assigned to
  a column or listed as not stored.
- The restore guard's volume holds a file that has no sample.
- A new seal does not open as plain AES-256-GCM without additional data.
- Opening the database a second time changes any of the sample rows.

A test that runs before every merge fails when a step after the database is
opened changes a table.

The following changes can leave everything in the file as it was, so the
author must recognise them and add a sentence to `Meanings` in
`cmd/dataformat/main.go`:

- A release reads an existing value differently in a way that none of the
  fixed questions asks about. The author can add a question to `DataAnswers`
  in `internal/server/data_format.go`, or to `answers` in
  `cmd/dataformat/values.go`, instead.
- A release relies on a new rule that an earlier release does not keep, such as
  one row that must always be deleted with another.
- The server gives an existing text column a new form in a place that neither
  `WriteDataSamples` nor `DataForms` runs.
- A start alters rows of a kind that the sample rows do not include, or alters
  rows after the database is opened.

`scripts/data-rollback.py` tests two source trees together: it starts the
earlier release on data that the later one wrote. It cannot show that a
listed or unlisted change in meaning is safe.

## What the logs leave out

The gateway writes no codes, cookies, card codes or invitation links to its
own log. The server's access log never records the session cookie, and it
leaves break-glass scans and invitation links out entirely, so that neither a
card's code nor an invitation's token reaches it.
