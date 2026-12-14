package server

import (
	"context"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

var (
	symbolRef   = regexp.MustCompile(`bb-sym-[a-z][a-z-]*`)
	symbolDef   = regexp.MustCompile(`<symbol id="(bb-sym-[a-z-]+)"`)
	svgTag      = regexp.MustCompile(`<svg\b[^>]*>`)
	drawingTag  = regexp.MustCompile(`<(?:path|circle|rect|line|polyline|polygon|ellipse|symbol)\b`)
	symbolClass = regexp.MustCompile(`^<svg class="bb-sym[ "]`)
)

// sheetIDs are the symbol ids in Label's sheet.
func sheetIDs() map[string]bool {
	ids := map[string]bool{}
	for _, m := range symbolDef.FindAllStringSubmatch(string(labelSymbols), -1) {
		ids[m[1]] = true
	}
	return ids
}

// unknownSymbols are the symbol ids in src that the sheet lacks. The classes
// bb-sym, bb-sym--16 and the like are not ids, and bb-sprite is not a symbol.
func unknownSymbols(src string, have map[string]bool) []string {
	var bad []string
	for _, id := range symbolRef.FindAllString(src, -1) {
		if strings.HasPrefix(id, "bb-sym--") || id == "bb-sym" || have[id] {
			continue
		}
		bad = append(bad, id)
	}
	return bad
}

// adminSources are the files that name symbols: every template, the search
// script and the Go files that hold an icon id.
func adminSources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{"templates", "static"} {
		entries, err := fs.ReadDir(templatesFS, dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if b, err := fs.ReadFile(templatesFS, dir+"/"+e.Name()); err == nil && !strings.Contains(e.Name(), "label") {
				out[dir+"/"+e.Name()] = string(b)
			}
		}
	}
	out["static/search.js"] = string(searchScript)
	for _, f := range []string{"admin_roles_view.go", "admin_app_feeds.go", "admin_roles_script.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[f] = string(b)
	}
	return out
}

// Every symbol an admin template, script or icon constant names is in Label's
// sheet. A missing target draws nothing, and nothing else shows it.
func TestSymbolIDsExistInLabelSheet(t *testing.T) {
	have := sheetIDs()
	if len(have) < 40 {
		t.Fatalf("found only %d symbols in the sheet", len(have))
	}
	used := map[string]bool{}
	for name, src := range adminSources(t) {
		for _, id := range unknownSymbols(src, have) {
			t.Errorf("%s names %s, which is not in Label's symbol sheet", name, id)
		}
		for _, id := range symbolRef.FindAllString(src, -1) {
			used[id] = true
		}
	}
	if len(used) < 20 {
		t.Errorf("only %d symbols are named; the scan has lost its sources", len(used))
	}
	// The scan is held to a planted fault.
	if bad := unknownSymbols(`<use href="#bb-sym-nonesuch"/>`, have); !slices.Equal(bad, []string{"bb-sym-nonesuch"}) {
		t.Errorf("a planted unknown symbol was not found: %v", bad)
	}
	if bad := unknownSymbols(`<svg class="bb-sym bb-sym--16 bb-sym--alone"><use href="#bb-sym-lock"/></svg>`, have); len(bad) != 0 {
		t.Errorf("a good symbol was reported: %v", bad)
	}
}

// drawingAllowlist names the admin templates that may hold an inline svg with
// its own paths, each with its reason. It is empty: every drawing is a symbol.
var drawingAllowlist = map[string]string{}

// drawingFaults are the inline drawings in an admin template: an svg that is
// not a symbol, or any path, circle or rect of its own.
func drawingFaults(name, src string) []string {
	var out []string
	for _, tag := range svgTag.FindAllString(src, -1) {
		if !symbolClass.MatchString(tag) {
			out = append(out, name+": an svg that is not a symbol: "+tag)
		}
	}
	if drawingTag.MatchString(src) {
		out = append(out, name+": a drawing of its own (path, circle, rect or symbol)")
	}
	return out
}

// No admin template draws a symbol of its own: each refers to Label's sheet,
// which the page frame writes once.
func TestAdminTemplatesDrawNothingOfTheirOwn(t *testing.T) {
	n := 0
	for name, src := range adminSources(t) {
		if !strings.HasPrefix(name, "templates/admin_") {
			continue
		}
		n++
		if _, ok := drawingAllowlist[name]; ok {
			continue
		}
		for _, f := range drawingFaults(name, src) {
			t.Error(f)
		}
	}
	if n < 25 {
		t.Fatalf("scanned only %d admin templates", n)
	}
	if len(drawingFaults("x", `<svg viewBox="0 0 24 24"><path d="M1 1"/></svg>`)) == 0 {
		t.Error("a planted drawing was not found")
	}
	if len(drawingFaults("x", `<svg class="bb-sym bb-sym--16" aria-hidden="true"><use href="#bb-sym-lock"/></svg>`)) != 0 {
		t.Error("a symbol was reported as a drawing")
	}
}

// The tile attribute is always 1 to 6, whatever the app's name.
func TestTileColourIsOneToSix(t *testing.T) {
	seen := map[int]bool{}
	for _, name := range []string{"handbook", "planka", "a", "", "Reading insights", "zeds", "notebook", "ünïcode", "lab-db", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8"} {
		_, tone := appTileParts(name, "")
		if tone < 1 || tone > 6 {
			t.Errorf("appTileParts(%q) tone = %d, want 1 to 6", name, tone)
		}
		seen[tone] = true
		html := string(appTile(name, ""))
		if !regexp.MustCompile(`^<span class="bb-tile" data-tile="[1-6]" aria-hidden="true">`).MatchString(html) {
			t.Errorf("appTile(%q) = %s", name, html)
		}
		if _, again := appTileParts(name, ""); again != tone {
			t.Errorf("the tile for %q changed between calls", name)
		}
	}
	if len(seen) < 4 {
		t.Errorf("only %d of the six colours were chosen", len(seen))
	}
	for name, src := range adminSources(t) {
		if strings.Contains(strings.ReplaceAll(src, "{{apptile ", ""), "apptile") || regexp.MustCompile(`\btile-\d\b`).MatchString(src) {
			t.Errorf("%s still names an Interlock tile class or colour", name)
		}
	}
}

// A server that sets no logo shows the pack's icon on the sign-in and admin
// pages; a logo that the server sets wins.
func TestTabIcon(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	link := `<link rel="icon" href="` + tabIconAddr() + `" type="image/svg+xml" sizes="any">`

	rec := c.get(tabIconAddr(), nil)
	want, _ := labelFS.ReadFile(labelIconPath)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/svg+xml" || rec.Body.String() != string(want) {
		t.Fatalf("the icon = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("icon Cache-Control = %q", got)
	}
	for _, bad := range []string{tabIconPrefix + "0000000000000000/icon.svg", tabIconPrefix + tabIconVersion + "/other.svg", tabIconPrefix + tabIconVersion + "/", tabIconPrefix + "icon.svg"} {
		if rec := c.get(bad, nil); rec.Code != 404 {
			t.Errorf("%s = %d, want 404", bad, rec.Code)
		}
	}

	if !strings.Contains(c.get("/login", nil).Body.String(), link) {
		t.Error("the sign-in page does not link the pack's icon")
	}
	ac := newClient(t, srv.Handler())
	loginAs(t, ac, sender, "admin@example.com", nil)
	admin := ac.get("/admin/", nil)
	if !strings.Contains(admin.Body.String(), link) {
		t.Error("the admin page does not link the pack's icon")
	}
	// The icon is an image from this host, which the site-wide img-src allows.
	if csp := admin.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self';") {
		t.Errorf("admin CSP = %q, want img-src 'self'", csp)
	}

	if err := srv.store.SetBrandingImage(context.Background(), store.BrandingLogo, []byte{0x89, 'P', 'N', 'G', 1, 2}, "image/png"); err != nil {
		t.Fatal(err)
	}
	srv.forgetBranding()
	for name, body := range map[string]string{"sign-in": c.get("/login", nil).Body.String(), "admin": ac.get("/admin/", nil).Body.String()} {
		if strings.Contains(body, "image/svg+xml") {
			t.Errorf("the %s page links the pack's icon although the server sets a logo", name)
		}
	}
	if !strings.Contains(c.get("/login", nil).Body.String(), `<link rel="icon" href="/logo.img?v=`) {
		t.Error("the sign-in page does not link the server's logo")
	}
}

// The sheet is written once into each admin page, and the person-facing pages
// carry only the five symbols they draw.
func TestSymbolSheetInFrames(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	ac := newClient(t, srv.Handler())
	loginAs(t, ac, sender, "admin@example.com", nil)
	body := ac.get("/admin/", nil).Body.String()
	if strings.Count(body, `class="bb-sprite"`) != 1 || !strings.Contains(body, `<body class="bb-ui">`+"\n"+`<svg xmlns="http://www.w3.org/2000/svg" class="bb-sprite"`) {
		t.Error("the admin page does not inline the sheet once, straight after the body tag")
	}
	if strings.Contains(body, `style="position:absolute"`) {
		t.Error("the admin page still carries an inline style for a sprite")
	}
	// A person-facing page carries only the symbols it refers to, and none
	// when it draws none.
	login := newClient(t, srv.Handler()).get("/login", nil).Body.String()
	if strings.Contains(login, "<symbol ") || strings.Contains(login, "data-symbols") {
		t.Error("a sign-in page that draws no symbol carries a sheet")
	}
	page := withPersonSymbols([]byte(`<body>` + string(symbolPlaceholder) + `<svg><use href="#bb-sym-clock"/></svg><svg><use href="#bb-sym-clock"/></svg><svg><use href="#bb-sym-passkey"/></svg>`))
	if n := strings.Count(string(page), "<symbol "); n != 2 || strings.Contains(string(page), "data-symbols") {
		t.Errorf("a page that draws two symbols carries %d: %s", n, page)
	}
}

// The policies change only by the three exact stylesheet addresses that the symbols and the scenes need (symbols.css, illustrations.css and the pack's palette.css): nothing else in the admin policy or the site-wide policy moves.
func TestPoliciesUnchangedBeyondSymbolsCSS(t *testing.T) {
	standardOnly(t)
	srv, _ := testServer(t)
	site := srv.csp
	wantSite := "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action "
	if !strings.HasPrefix(site, wantSite) || strings.Contains(site, "label") || strings.Contains(site, "/icon/") {
		t.Errorf("the site-wide policy = %q", site)
	}
	got := srv.adminCSP("")
	before := got
	for _, p := range []string{"ui/symbols.css", "ui/illustrations.css", "brands/backbar/illustrations/palette.css"} {
		addr := srv.origin + labelAddr(p)
		if strings.Count(got, addr) != 1 {
			t.Fatalf("the admin policy does not name %s once", addr)
		}
		before = strings.Replace(before, " "+addr, "", 1)
	}
	var styles []string
	for _, p := range []string{"brands/backbar/brand.css", "ui/common.css", "ui/instruments.css", "ui/controls.css", "ui/finder.css", "brands/fonts/fonts.css"} {
		styles = append(styles, srv.origin+labelAddr(p))
	}
	var fonts []string
	for _, p := range labelPreloadedAndItalic() {
		fonts = append(fonts, srv.origin+labelAddr(p))
	}
	wantBefore := strings.Replace(site, "style-src 'unsafe-inline'", "style-src 'unsafe-inline' "+strings.Join(styles, " "), 1) +
		"; font-src " + strings.Join(fonts, " ") + "; script-src " + srv.origin + searchScriptPath + "; connect-src " + srv.origin + searchJSONPath
	if before != wantBefore {
		t.Errorf("the admin policy differs beyond the three stylesheets:\n got  %s\n want %s", before, wantBefore)
	}
}

func labelPreloadedAndItalic() []string {
	return []string{
		"brands/fonts/AtkinsonHyperlegibleNext-Variable.woff2",
		"brands/fonts/AtkinsonHyperlegibleNext-Italic-Variable.woff2",
		"brands/fonts/Figtree-Variable.woff2",
	}
}
