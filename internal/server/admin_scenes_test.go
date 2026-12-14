package server

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

const sceneAttrs = `class="bb-scene" aria-hidden="true" focusable="false" xmlns=`

func sceneCount(body string) int { return strings.Count(body, `class="bb-scene"`) }

// sceneNames are the scenes that the templates and the Go files name.
func sceneNames(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	re := regexp.MustCompile(`(?:\{\{scene|personScene\()\s*"([a-z0-9-]+)"`)
	for name, src := range adminSources(t) {
		_ = name
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			names[m[1]] = true
		}
	}
	return names
}

// Every scene that a page names is in the copy of Label, and a scene is
// written as decoration.
func TestSceneIDsExistAndAreDecoration(t *testing.T) {
	names := sceneNames(t)
	names["passkey-setup-spot"] = true // named in templates.go, which adminSources does not read
	if len(names) != 5 {
		t.Errorf("the pages name %d scenes, want the five the owner approved: %v", len(names), names)
	}
	for n := range names {
		b, err := labelFS.ReadFile(sceneDir + n + ".svg")
		if err != nil || !strings.HasPrefix(string(b), "<svg ") {
			t.Errorf("the copy of Label has no scene %q", n)
			continue
		}
		if got := string(labelScene(n)); !strings.HasPrefix(got, "<svg "+sceneAttrs) {
			t.Errorf("scene %s = %.80s", n, got)
		}
		if strings.Contains(string(b), "<text") || strings.Contains(string(b), "<title") {
			t.Errorf("scene %s holds text", n)
		}
	}
}

// Each of the five scenes shows where the owner approved it and nowhere else.
func TestScenesOnTheirFivePagesOnly(t *testing.T) {
	standardOnly(t)

	// The person's page: the stations above the answer, and the suspension
	// before it is made.
	srv, _, admin := stServer(t)
	person := admin.get("/admin/people?email="+url.QueryEscape(stAmy), nil).Body.String()
	if sceneCount(person) != 2 || !strings.Contains(person, `viewBox="0 30 900 260"`) || !strings.Contains(person, `viewBox="0 20 600 370"`) {
		t.Errorf("the person's page has %d scenes, want the stations and the suspension", sceneCount(person))
	}
	for _, w := range peopleWords.Stations {
		if !strings.Contains(person, "<li>"+w+"</li>") {
			t.Errorf("the stations list lacks %q", w)
		}
	}
	if err := srv.store.SuspendAccess(context.Background(), stAmy, "admin@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if n := sceneCount(admin.get("/admin/people?email="+url.QueryEscape(stAmy), nil).Body.String()); n != 1 {
		t.Errorf("the page of a suspended person has %d scenes, want only the stations", n)
	}
	// The page that asks for an address has none.
	if n := sceneCount(admin.get("/admin/people", nil).Body.String()); n != 0 {
		t.Errorf("the page that finds a person has %d scenes", n)
	}

	// Invitations: only the empty list.
	isrv, c := hideAdmin(t, testAppRolesWithPaths)
	if n := sceneCount(page(t, c, "/admin/invitations")); n != 1 || !strings.Contains(page(t, c, "/admin/invitations"), `viewBox="0 0 200 150"`) {
		t.Errorf("the empty invitations list has %d scenes, want 1", n)
	}
	now := time.Now()
	if _, err := isrv.store.CreateInvitations(context.Background(), []store.Invitation{{
		Email: "k.lee@example.org", App: "canteen", Role: "user", TokenHash: "h", CreatedBy: "admin@example.com",
		CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	isrv.forgetRoles()
	if n := sceneCount(page(t, c, "/admin/invitations")); n != 0 {
		t.Errorf("an invitations list with a row has %d scenes", n)
	}

	// The new-card page, and none of the pages around it.
	if n := sceneCount(page(t, c, "/admin/break/new")); n != 1 {
		t.Errorf("the new-card page has %d scenes, want 1", n)
	}
	for _, p := range []string{"/admin/", "/admin/apps", "/admin/groups", "/admin/break", "/admin/settings", "/admin/give", "/admin/sessions"} {
		if n := sceneCount(page(t, c, p)); n != 0 {
			t.Errorf("%s has %d scenes", p, n)
		}
	}
}

// The passkeys page draws the setup spot only while it offers the setup-code
// field, and its stylesheets come inline, so its policy is the site-wide one.
func TestPasskeySceneOnlyWithSetupCodeField(t *testing.T) {
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	testGuardApp(t, srv, "vault")
	srv.appRoles.Apps["vault"].Passkey = true
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	phoneSignIn(t, c, sender, pkrAmy)
	pkrSaveCode(t, srv, pkrAmy, pkrCode)
	srv.now = func() time.Time { return start.Add(passkeyFreshness + time.Minute) }
	rec := c.get("/passkeys", phone)
	body := rec.Body.String()
	if !strings.Contains(body, "/passkeys/setup-code") {
		t.Fatal("the fixture does not offer the setup-code field")
	}
	if sceneCount(body) != 1 || !strings.Contains(body, `<html lang="en" data-brand-dark>`) || !strings.Contains(body, "--bb-scene-paper") || !strings.Contains(body, `.bb-ui .bb-scene`) && !strings.Contains(body, ".bb-scene") {
		t.Errorf("the passkeys page does not carry the setup scene with its palette (scenes %d)", sceneCount(body))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != srv.csp && !strings.HasPrefix(csp, srv.csp+";") {
		t.Errorf("the passkeys page's policy = %q, want the site-wide one", csp)
	}
	// No field, no scene.
	srv.appRoles.Apps["vault"].Passkey = false
	if body := c.get("/passkeys", phone).Body.String(); strings.Contains(body, "/passkeys/setup-code") || sceneCount(body) != 0 || strings.Contains(body, "--bb-scene") || strings.Contains(body, "data-brand-dark") {
		t.Error("the passkeys page carries a scene with no setup-code field")
	}
}

// chromeInArtRules lists the declarations that would give a drawing, or the
// row that holds it, a frame, a tint or a card. A spot or a vignette sits on
// the surface the words sit on, so none of its wrappers may carry one.
func chromeInArtRules(css string) []string {
	wrappers := regexp.MustCompile(`\.(art|art-spot|art-spot-lg|art-vignette|art-strip|cs-art|pk-spot|emptyline|headart)\b`)
	chrome := regexp.MustCompile(`(?:^|[;{\s])(border(?:-[a-z]+)*|background(?:-[a-z]+)*|box-shadow|outline|border-radius)\s*:`)
	var bad []string
	for _, m := range regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(css, -1) {
		if !wrappers.MatchString(m[1]) {
			continue
		}
		if c := chrome.FindStringSubmatch(m[2]); c != nil {
			bad = append(bad, strings.TrimSpace(m[1])+" has "+c[1])
		}
	}
	return bad
}

// No rule in the admin pages or the person pages gives a drawing's wrapper a
// border, a background, a shadow or a radius, and a planted fault is caught.
func TestDrawingWrappersCarryNoFrame(t *testing.T) {
	if got := chromeInArtRules(".art-spot { width: 120px; background: #eee }"); len(got) != 1 {
		t.Fatalf("a planted background was not caught: %v", got)
	}
	if got := chromeInArtRules(".pv x .emptyline { border-radius: 12px }"); len(got) != 1 {
		t.Fatalf("a planted radius was not caught: %v", got)
	}
	if got := chromeInArtRules(".art { flex: none; max-width: 100%; } .art-spot { width: 120px; }"); len(got) != 0 {
		t.Fatalf("a plain wrapper was refused: %v", got)
	}
	for name, src := range adminSources(t) {
		if !strings.HasSuffix(name, ".html") {
			continue
		}
		for _, b := range chromeInArtRules(src) {
			t.Errorf("%s: %s", name, b)
		}
	}
}
