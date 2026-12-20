---
title: How the admin pages take Label
summary: Which release of Label the admin pages use, how the copy of it is made and served, and how to move to a newer release.
weight: 12
lastmod: 2026-12-14
---

Label is Backbar's shared appearance repository. The admin pages take their colours, typefaces and shared page elements from Label's Backbar pack, so that every Backbar page looks alike.

## What the pages take

The pages take seven stylesheets and three font files. The stylesheets are the Backbar pack's `brand.css`, and Label's `common.css`, `instruments.css`, `controls.css`, `finder.css`, `symbols.css` and `illustrations.css`, with the pack's scene `palette.css`. The fonts are Figtree for headings and Atkinson Hyperlegible Next, in upright and italic, for text. The pack follows the device into dark mode because the admin pages set `data-brand-dark` on the root element.

Each page sets `bb-ui` on its body, which is the scope that Label's classes work within. Label owns how an element looks, and the gateway owns the words and the meaning. For the instruments, the gateway reads each level from the code that makes the decision, and Label only draws it.

## Symbols, tiles and the tab icon

Every symbol on an admin page comes from Label's sheet, `ui/symbols.svg`, which each page frame writes once straight after the opening `body` tag. A symbol is an `svg` with the class `bb-sym` that holds one `use` element, and no admin template draws a path of its own. `TestSymbolIDsExistInLabelSheet` fails when a template, a script or an icon constant names a symbol that the sheet lacks, and `TestAdminTemplatesDrawNothingOfTheirOwn` fails on an inline drawing.

An app's tile is Label's `bb-tile`, with `data-tile` from 1 to 6 chosen from a hash of the app's name.

The person-facing pages load none of Label's stylesheets. Each carries a small sheet of only the symbols it refers to, drawn from the same file, and a page that refers to none carries no sheet.

When the server sets no logo, the sign-in pages and the admin pages link the pack's `icon.svg` as the tab icon, served from `/icon/<version>/icon.svg` with a year's cache. A logo that the server sets takes its place. The site-wide policy already allows `img-src 'self'`, so the icon needs no new directive.

Five drawings from Label's Backbar pack appear in five places and nowhere else, and each stands on the surface the words stand on, with no frame, tint or card of its own. The empty list of invitations takes `invitation-spot` beside its sentence, the new-card page takes `break-glass-spot` beside its heading, and the passkeys page takes `passkey-setup-spot` beside the setup-code sentence while it offers that field. The suspension confirmation takes `suspended-vignette` beside its text, and the person's page takes `stations-vignette` above the answer. Each is inline, is decoration (`aria-hidden="true" focusable="false"`, which the gateway adds from the copy as Label's accessor does), and is left out of print. The admin policy names `illustrations.css` and the pack's `palette.css` by exact address. The passkeys page loads none of Label's files, so it carries the two stylesheets inline in its own style element, and its policy stays the site-wide one. `TestScenesOnTheirFivePagesOnly`, `TestPasskeySceneOnlyWithSetupCodeField` and `TestDrawingWrappersCarryNoFrame` hold the places and the plain wrappers.

The admin pages are one frame deep. Inside a panel a group is set apart by a heading, by space, by a thin divider or by a rule on its left edge, and never by a second box. A confirmation takes Label's `bb-confirm`, an empty list takes `bb-empty`, and a choice in a form has no frame of its own, with dividers between the choices and a rule on the left of the chosen one. A choice is a Label `bb-choice` in a `bb-choices` list, and a row that carries a token, a thumbnail or a reach reading is a `bb-choice--row`. The one case that does not fit is the length-of-access choice on the invitation page, where an end-date field sits between its two choices, so each choice has its own `bb-choices` list. `TestNoBoxInsideABox` reads the CSS and the markup of the admin templates and refuses a bordered or tinted box inside another one, with a short list of controls that keep their own edge.

A role or a kind of account is a plain `bb-kind` word, and a holder is Label's flag, `bb-token`. No admin rule has a fully rounded radius, apart from avatars, step markers, radio buttons and status pips, which `TestNoPillsInAdminPages` lists with a reason each.

## The pin

The pin is the `github.com/backbar-dev/label` line in `go.mod`, and the module checksum in `go.sum` fixes the bytes. No other file records the release.

The gateway does not import Label. Only the command `cmd/labelcopy` imports it, and the running gateway serves a copy of the files.

## The copy

`go run ./cmd/labelcopy` reads the module and writes the files under `internal/server/static/label`. It keeps only the `@font-face` rules for the three copied fonts so every URL in the sheet is served and allowed by the page policy. The files include the symbol sheet and the pack's icon, which the gateway embeds and does not serve as files of the copy. It also writes `VENDOR.md` there, which gives the release and the SHA-256 of each file. The licence of each font sits beside it.

`scripts/regen.sh` runs the command, and the test `TestCopyMatchesLabel` in `cmd/labelcopy` fails when a file in the copy differs from the module. The test also fails when the copy holds a file that the command does not write.

## How the pages are served

The gateway serves each file of the copy from its own origin, at `/admin/label/<version>/<path>`. The version is the first sixteen hexadecimal digits of a hash of the files, so a new copy has new addresses. At the current version a browser may keep a file for a year. At any other version, and for any file outside the list, the gateway answers with a 404.

The admin pages' Content-Security-Policy names each address exactly. It allows the stylesheets and the three fonts and nothing else from this host, and it adds no `'unsafe-inline'` to the one the site-wide policy already carries for the style elements of pages not yet moved. The pages make no request to another host.

## Moving to a newer release

Run `go get github.com/backbar-dev/label@<version>`, then `go run ./cmd/labelcopy`, then `go test ./cmd/labelcopy ./internal/server`. Commit `go.mod`, `go.sum` and the changed files under `internal/server/static/label` together.

A release that changes a class name or a token needs a look at the pages, because the gateway's own style elements still set a few rules of their own. Rendering the apps list in light and in dark, and at a narrow width, shows most of what a release changes.

## What has moved

The shared frame (the header, the navigation, the page width, headings, links, tables, buttons and the notices after an action) takes its values from the pack's tokens. The sub-tabs and the notices use Label's classes. The Apps list uses Label's finder, list, token and reach instrument. The other admin pages keep their own style elements, which now read the pack's tokens.

## Nothing scrolls sideways

No admin page or region scrolls sideways at any width. A list or table stacks its rows below 800 pixels, each cell after the first carrying the words of its column in `data-label`, and its text wraps. The Apps list does this with Label's own rules. The other tables do it with a local rule, `table.stack`, which reads the width of the wrapper around the table, and the pages that keep fixed rows let their text wrap below 720 pixels. `TestNoSidewaysScroll` reads every template and every embedded stylesheet, and fails on an overflow that scrolls along the line and on a table cell that is set not to wrap.

Reach bars turn amber, through `bb-ins--weaker`, at the steps that admit people who are not identified, and a break-glass card holder is Label's `bb-token--danger`.
