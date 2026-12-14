package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
)

// sideNav is the sidebar of an admin page: from its opening tag to its end.
func sideNav(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `<nav class="side" id="adminnav"`)
	if i < 0 {
		return ""
	}
	j := strings.Index(page[i:], "</nav>")
	if j < 0 {
		t.Fatal("the sidebar is not closed")
	}
	return page[i : i+j]
}

// Every admin page is drawn inside the shell: the sidebar names the six
// sections and the Settings gear, each linked to its page, and exactly one
// of them is marked as the current page, the one the page belongs to. A
// section of several pages shows them as sub-tabs, one of them current.
func TestEveryAdminPageIsInTheShell(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	manifest := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte(testCardManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _, c := setupServer(t, func(cfg *config.Config) {
		cfg.AppRolesFile = manifest
		cfg.MemberReaders = []config.MemberReader{{App: "digest", Token: digestToken, Groups: []string{"coordinators"}}}
	})
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "notebook", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	if err := srv.store.CreateGroup(t.Context(), "coordinators", ""); err != nil {
		t.Fatal(err)
	}
	card, _ := newCard(t, srv, c, "Workshop 3", "/")
	design := strconv.FormatInt(firstDesign(t, srv).ID, 10)

	sections := []struct{ label, href string }{
		{"Home", "/admin/"},
		{"People", "/admin/people"},
		{"Apps", "/admin/apps"},
		{"Groups", "/admin/groups"},
		{"Break-glass cards", "/admin/break"},
		{"Activity", "/admin/access"},
	}
	// Each page, the link marked current in the sidebar, and the sub-tab
	// marked current, if the section has sub-tabs.
	pages := []struct{ path, current, tab string }{
		{"/admin/", "/admin/", ""},
		{"/admin/people", "/admin/people", "/admin/people"},
		{"/admin/people?email=someone%40example.com", "/admin/people", "/admin/people"},
		{"/admin/invitations", "/admin/people", "/admin/invitations"},
		{"/admin/invitations/new", "/admin/people", "/admin/invitations"},
		{"/admin/sessions", "/admin/people", "/admin/sessions"},
		{"/admin/apps", "/admin/apps", ""},
		{"/admin/apps/notebook", "/admin/apps", ""},
		{"/admin/groups", "/admin/groups", "/admin/groups"},
		{"/admin/groups/new", "/admin/groups", "/admin/groups/new"},
		{"/admin/groups/staff", "/admin/groups", "/admin/groups"},
		{"/admin/break", "/admin/break", "/admin/break"},
		{"/admin/break/new", "/admin/break", "/admin/break"},
		{"/admin/break/" + strconv.FormatInt(card, 10), "/admin/break", "/admin/break"},
		{"/admin/break/designs", "/admin/break", "/admin/break/designs"},
		{"/admin/break/designs/new", "/admin/break", "/admin/break/designs"},
		{"/admin/break/designs/" + design, "/admin/break", "/admin/break/designs"},
		{"/admin/access", "/admin/access", "/admin/access"},
		{"/admin/audit", "/admin/access", "/admin/audit"},
		{"/admin/settings", "/admin/settings", "/admin/settings"},
		{"/admin/totp", "/admin/settings", "/admin/totp"},
		{"/admin/app-feeds", "/admin/settings", "/admin/app-feeds"},
	}
	for _, p := range pages {
		rec := c.get(p.path, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d", p.path, rec.Code)
			continue
		}
		body := rec.Body.String()
		nav := sideNav(t, body)
		if nav == "" {
			t.Errorf("%s is not drawn in the shell", p.path)
			continue
		}
		for _, s := range sections {
			if !strings.Contains(nav, `<a href="`+s.href+`"`) || !strings.Contains(nav, "</svg>"+s.label) {
				t.Errorf("%s: the sidebar does not link %s to %s", p.path, s.label, s.href)
			}
		}
		if !strings.Contains(nav, `<a class="gear" href="/admin/settings"`) || !strings.Contains(nav, `<span class="vh">Settings</span>`) {
			t.Errorf("%s: the sidebar has no Settings gear", p.path)
		}
		if n := strings.Count(nav, `aria-current="page"`); n != 1 {
			t.Errorf("%s: %d sidebar items are marked current, want 1", p.path, n)
		}
		if !strings.Contains(nav, `href="`+p.current+`" aria-current="page"`) {
			t.Errorf("%s: the sidebar does not mark %s as current", p.path, p.current)
		}
		tabs := ""
		if i := strings.Index(body, `<nav class="subtabs"`); i >= 0 {
			tabs = body[i : i+strings.Index(body[i:], "</nav>")]
		}
		switch {
		case p.tab == "" && tabs != "":
			t.Errorf("%s shows sub-tabs", p.path)
		case p.tab != "" && strings.Count(tabs, "aria-current=") != 1:
			t.Errorf("%s: %d sub-tabs are marked current, want 1", p.path, strings.Count(tabs, "aria-current="))
		case p.tab != "" && !strings.Contains(tabs, `href="`+p.tab+`" aria-current=`):
			t.Errorf("%s: the sub-tab %s is not marked current", p.path, p.tab)
		}
	}

	// A message page belongs to the section of the address it answers.
	rec := c.postForm("/admin/groups", url.Values{"csrf": {csrfOf(t, c, "/admin/groups/new")}, "name": {"Not a name!"}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(sideNav(t, rec.Body.String()), `<a href="/admin/groups" aria-current="page">`) {
		t.Errorf("the message page after a refused group = %d, not under Groups", rec.Code)
	}
}

// The admin pages' stylesheets and fonts are the copy of Label, served from
// this host under the admin door, each with its type and a year's cache at the
// current version, and the pages' policy names each address exactly.
func TestAdminLabelServedFromSelf(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	anon := newClient(t, srv.Handler())
	css, woff := "text/css; charset=utf-8", "font/woff2"
	assets := []struct{ path, typ, start string }{
		{"brands/backbar/brand.css", css, "/* Backbar"},
		{"brands/fonts/fonts.css", css, "/* Self-hosted fonts"},
		{"brands/fonts/Figtree-Variable.woff2", woff, "wOF2"},
		{"brands/fonts/AtkinsonHyperlegibleNext-Variable.woff2", woff, "wOF2"},
		{"brands/fonts/AtkinsonHyperlegibleNext-Italic-Variable.woff2", woff, "wOF2"},
		{"ui/common.css", css, "/* Label shared UI"},
		{"ui/instruments.css", css, "/* Label instruments"},
		{"ui/controls.css", css, "/* Label controls"},
		{"ui/finder.css", css, "/* Label finder"},
		{"ui/symbols.css", css, "/* Label symbols"},
		{"ui/illustrations.css", css, "/* Label scenes"},
		{"brands/backbar/illustrations/palette.css", css, "/* Scene palette"},
	}
	if rec := anon.get(labelAddr(assets[0].path), nil); rec.Code != http.StatusFound {
		t.Errorf("a stylesheet without a sign-in = %d, want the admin door", rec.Code)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	for _, a := range assets {
		rec := c.get(labelAddr(a.path), nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != a.typ || !strings.HasPrefix(rec.Body.String(), a.start) {
			t.Errorf("%s = %d %q", a.path, rec.Code, rec.Header().Get("Content-Type"))
		}
		if got := rec.Header().Get("Cache-Control"); got != "private, max-age=31536000, immutable" {
			t.Errorf("%s Cache-Control = %q", a.path, got)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s is served without nosniff", a.path)
		}
	}
	for _, bad := range []string{
		labelPrefix + labelVersion + "/brands/fonts/OFL-figtree.txt",
		labelPrefix + labelVersion + "/VENDOR.md",
		labelPrefix + labelVersion + "/brands/neutral/brand.css",
		labelPrefix + labelVersion + "/ui/engineering.css",
		labelPrefix + labelVersion + "/",
		labelPrefix + "0000000000000000/ui/common.css",
		labelPrefix + "ui/common.css",
	} {
		if rec := c.get(bad, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", bad, rec.Code)
		}
	}
	// The retired fonts have no address any longer.
	if rec := c.get("/admin/fonts/plus-jakarta-sans-2.071-latin.woff2", nil); rec.Code != http.StatusNotFound {
		t.Errorf("a retired font = %d, want 404", rec.Code)
	}

	rec := c.get("/admin/", nil)
	d := cspDirectives(rec.Header().Get("Content-Security-Policy"))
	var wantStyle, wantFont []string
	for _, a := range assets {
		addr := "https://auth.example.com" + labelAddr(a.path)
		if a.typ == woff {
			wantFont = append(wantFont, addr)
		} else {
			wantStyle = append(wantStyle, addr)
		}
	}
	slices.Sort(wantStyle)
	slices.Sort(wantFont)
	gotStyle := slices.Clone(d["style-src"])
	if i := slices.Index(gotStyle, "'unsafe-inline'"); i != 0 {
		t.Errorf("style-src = %v, want 'unsafe-inline' first, as the site-wide policy has it", d["style-src"])
	} else {
		gotStyle = gotStyle[1:]
	}
	gotFont := slices.Clone(d["font-src"])
	slices.Sort(gotStyle)
	slices.Sort(gotFont)
	if !slices.Equal(gotStyle, wantStyle) {
		t.Errorf("style-src addresses = %v, want %v", gotStyle, wantStyle)
	}
	if !slices.Equal(gotFont, wantFont) {
		t.Errorf("font-src = %v, want %v", gotFont, wantFont)
	}
	for _, name := range []string{"style-src", "font-src"} {
		for _, src := range d[name] {
			if src == "'self'" || src == "*" || src == "https:" || src == "data:" || strings.HasSuffix(src, "/") {
				t.Errorf("%s allows %q, which is broader than the exact addresses", name, src)
			}
		}
	}
	if strings.Count(rec.Header().Get("Content-Security-Policy"), "'unsafe-inline'") != 1 || !strings.Contains(strings.Join(d["default-src"], " "), "'none'") ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src https://auth.example.com/admin/search.js;") {
		t.Errorf("admin CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	body := rec.Body.String()
	for _, a := range assets[:1] {
		if !strings.Contains(body, `<link rel="stylesheet" href="`+labelAddr(a.path)+`">`) {
			t.Errorf("the admin page does not link %s", a.path)
		}
	}
	for _, a := range assets {
		if strings.HasPrefix(a.path, "ui/") && !strings.Contains(body, `<link rel="stylesheet" href="`+labelAddr(a.path)+`">`) {
			t.Errorf("the admin page does not link %s", a.path)
		}
	}
	// Label's sheet names the SVG namespace, which loads nothing.
	body = strings.ReplaceAll(body, `xmlns="http://www.w3.org/2000/svg"`, "")
	for _, bad := range []string{"fonts.googleapis", "fonts.gstatic", "url(/admin/fonts/", "http://", "<script src=\"http"} {
		if strings.Contains(body, bad) {
			t.Errorf("the admin page loads from elsewhere: %q", bad)
		}
	}
	if !strings.Contains(body, `<html lang="en" data-brand-dark>`) || !strings.Contains(body, `<body class="bb-ui">`) {
		t.Error("the admin page does not carry Label's root")
	}
	// The public pages are unchanged: no fonts and no stylesheets from Label.
	if csp := anon.get("/login", nil).Header().Get("Content-Security-Policy"); strings.Contains(csp, "font-src") || strings.Contains(csp, "/admin/label/") {
		t.Errorf("login CSP = %q", csp)
	}
}

func TestTileLettersAndInitials(t *testing.T) {
	for in, want := range map[string]string{
		"Reading insights": "Ri", "NoteBook": "Nb", "Planka": "Pl", "LAB-DB": "Ld", "X": "X", "": "?", "handbook": "Ha",
	} {
		if got := tileLetters(in); got != want {
			t.Errorf("tileLetters(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"jo.smith@example.com": "JS", "admin@example.com": "AD", "a@x": "A"} {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
	//lint:ignore SA4000 the test is that two calls give the same tile.
	if appTile("handbook", "Handbook") != appTile("handbook", "Handbook") {
		t.Error("an app's tile is not the same every time")
	}
}
