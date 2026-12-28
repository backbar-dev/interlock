//go:build !demo

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
)

// The standard build has no demonstration route on the public listener or
// the members listener.
func TestStandardBuildHasNoDemoRoutes(t *testing.T) {
	srv, _ := testServer(t)
	answersAsUnknown(t, "public listener", srv.Handler(), demoPaths)
	answersAsUnknown(t, "members listener", srv.MembersHandler(), demoPaths)
	if !adminPages {
		t.Fatal("the standard build has no admin pages")
	}
}

// demoPaths are the demonstration build's routes, present and planned. The
// standard build must answer every one as an unknown path, on every
// listener.
var demoPaths = []string{
	"/demo", "/demo/", "/demo/send", "/demo/start", "/demo/code", "/demo/x",
	"/demo/switch", "/demo/switch?as=admin", "/demo/switch?as=member", "/demo/panel.js", "/demo/frame.js",
	"/v1/demo", "/v1/demo/workspaces", "/v1/demo/workspaces/wabc", "/v1/demo/workspaces/wabc/revoke",
}

// The standard build names itself standard, and standardOnly runs the test
// it guards, so that no mis-set build value can skip the standard suite.
func TestStandardOnlyRunsInTheStandardBuild(t *testing.T) {
	if config.Build != "standard" {
		t.Fatalf("config.Build = %q in the standard build", config.Build)
	}
	ran := false
	t.Run("guarded", func(t *testing.T) {
		standardOnly(t)
		ran = true
	})
	if !ran {
		t.Fatal("standardOnly skipped a test in the standard build")
	}
}

// The standard build's demoSignInAllowed allows every address, a
// demonstration delivery's form or not, so grantStillValid is as it was for
// every sign-in.
func TestStandardBuildAllowsEverySignIn(t *testing.T) {
	srv, _ := testServer(t)
	ctx := context.Background()
	for _, addr := range []string{"amy@example.com", "alex.morgan.k4q7za@demo.example.invalid", "admin.abcdefghijklmnop@demo.example.invalid", "x@demo.example.invalid", ""} {
		if err := srv.demoSignInAllowed(ctx, addr); err != nil {
			t.Errorf("%q refused: %v", addr, err)
		}
		if err := srv.grantStillValid(ctx, session.Identity{Email: addr}); err != nil {
			t.Errorf("grantStillValid(%q): %v", addr, err)
		}
	}
}

// The standard build's side of every demonstration hook changes nothing:
// the code a code was sent to is the address signed in, every page is drawn
// as itself with its data untouched, no route is filtered, no script is
// added, and no value is redacted.
func TestStandardBuildDemoHooksChangeNothing(t *testing.T) {
	srv, _ := testServer(t)
	st := session.State{Email: "admin.abcdefghijklmnop@demo.example.invalid", Handoff: "x", Redirect: "https://app.example.com/"}
	before := st
	rec := httptest.NewRecorder()
	if !srv.demoAccountFor(rec, httptest.NewRequest(http.MethodPost, "/verify-code", nil), &st) || st != before || rec.Code != http.StatusOK || rec.Body.Len() != 0 || len(rec.Header()) != 0 {
		t.Errorf("demoAccountFor changed the sign-in: %+v %d", st, rec.Code)
	}
	for _, page := range []string{"code", "session_options", "welcome", "login", "message"} {
		data := pageData{Email: "amy@example.com", Identity: "amy@example.com", SessionsLink: true}
		if got := srv.demoPage(page, &data); got != page || data.Demo != nil || !data.SessionsLink || data.Email != "amy@example.com" {
			t.Errorf("demoPage(%q) = %q, %+v", page, got, data)
		}
		if s := srv.demoScripts(pageData{}); s != nil {
			t.Errorf("demoScripts: %v", s)
		}
	}
	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if fmt.Sprintf("%p", srv.demoFilter(inner)) != fmt.Sprintf("%p", inner) {
		t.Error("demoFilter wraps the routes in the standard build")
	}
	if v := demoRedact("admin.abcdefghijklmnop@demo.example.invalid"); v != "admin.abcdefghijklmnop@demo.example.invalid" {
		t.Errorf("demoRedact: %q", v)
	}
	// Every response is kept out of any frame, as before.
	c := newClient(t, srv.Handler())
	for _, p := range []string{"/login", "/sessions", "/account/session", "/welcome", "/no-such-path", "/code.js"} {
		rec := c.get(p, nil)
		if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: %q %q", p, rec.Header().Get("X-Frame-Options"), rec.Header().Get("Content-Security-Policy"))
		}
	}
	// The standard sign-in page takes a typed address.
	if page := c.get("/login", nil).Body.String(); !strings.Contains(page, `name="email"`) || strings.Contains(page, `name="as"`) {
		t.Error("the standard sign-in page is not the address form")
	}
}
