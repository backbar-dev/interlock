package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/session"
)

// onwardTo is the address a page that sends a signed-in visitor on goes to,
// by itself and by its link, and "" for any other answer.
func onwardTo(rec *httptest.ResponseRecorder) string {
	to, ok := strings.CutPrefix(rec.Header().Get("Refresh"), "0;url=")
	if !ok || rec.Code != http.StatusOK || rec.Header().Get("Location") != "" ||
		!strings.Contains(html.UnescapeString(rec.Body.String()), `<a href="`+to+`">`+msgOnwardLink+`</a>`) {
		return ""
	}
	return to
}

// goesTo is where a browser goes after the answer: a redirect's address or
// the page's (onwardTo), and "" when it stays.
func goesTo(rec *httptest.ResponseRecorder) string {
	if to := rec.Header().Get("Location"); to != "" {
		return to
	}
	return onwardTo(rec)
}

// everyRoute lists each route the gateway registers, as "METHOD path" with
// every wildcard filled in, and the paths under /_backbar. It reads every call
// of Handle and HandleFunc in the sources of both builds, on any mux, and fails
// for a route it cannot read.
func everyRoute(t *testing.T) []string {
	t.Helper()
	consts := map[string]string{
		"givePath": givePath, "labelPrefix": labelPrefix, "searchPath": searchPath, "searchJSONPath": searchJSONPath,
		"searchScriptPath": searchScriptPath, "signedInPath": signedInPath,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var read func(e ast.Expr) (string, bool)
	read = func(e ast.Expr) (string, bool) {
		switch e := e.(type) {
		case *ast.BasicLit:
			v, err := strconv.Unquote(e.Value)
			return v, err == nil
		case *ast.Ident:
			v, ok := consts[e.Name]
			return v, ok
		case *ast.BinaryExpr:
			x, okX := read(e.X)
			y, okY := read(e.Y)
			return x + y, okX && okY && e.Op == token.ADD
		}
		return "", false
	}
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		src, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(src, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			on, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || on.Sel.Name != "Handle" && on.Sel.Name != "HandleFunc" {
				return true
			}
			if types.ExprString(call.Args[0]) == "context.Background()" {
				return true // a log handler's Handle, which takes a context
			}
			pattern, ok := read(call.Args[0])
			if !ok {
				t.Fatalf("%s registers a route this test cannot read: %s", fset.Position(call.Pos()), types.ExprString(call.Args[0]))
			}
			methods, path := []string{http.MethodGet, http.MethodPost}, pattern
			if method, rest, ok := strings.Cut(pattern, " "); ok {
				methods, path = []string{method}, rest
			}
			for _, method := range methods {
				seen[method+" "+wildcard.ReplaceAllString(path, "x")] = true
			}
			return true
		})
	}
	for _, path := range []string{handoffPath, signOutPath, startPath, sessionPath, backbarPrefix, backbarPrefix + "/x"} {
		seen["GET "+path], seen["POST "+path] = true, true
	}
	if len(seen) < 120 {
		t.Fatalf("read %d routes; the test no longer reads them all", len(seen))
	}
	return slices.Sorted(maps.Keys(seen))
}

// throughOnward records an answer, and whether any of it was written without
// passing onwardWriter.
type throughOnward struct {
	*httptest.ResponseRecorder
	passedBy bool
}

func (o *throughOnward) look() {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, ".(*onwardWriter).") {
			return
		}
		if !more {
			o.passedBy = true
			return
		}
	}
}

func (o *throughOnward) WriteHeader(status int) { o.look(); o.ResponseRecorder.WriteHeader(status) }

func (o *throughOnward) Write(b []byte) (int, error) { o.look(); return o.ResponseRecorder.Write(b) }

// No route of the sign-in host answers with a redirect to another origin,
// whatever the status, and whatever cookies the answer sets: each such
// redirect becomes the page. A redirect within the host and any other answer
// are unchanged. Only /verify, which the proxy asks, is left alone, and
// /_backbar at an app's own address. The rule is tried on its own with every
// kind of address, and then each route is asked through the whole server.
func TestOnwardPagesCoverEveryRoute(t *testing.T) {
	srv, _ := testServer(t)
	anyGuard(t, srv)
	own, app := srv.cfg.PublicURL, "https://app.example.com/x?a=1&b=%22%3E"
	// The ways of asking that must make no difference to the rule.
	ways := map[string]func(*http.Request){
		"plain":          func(*http.Request) {},
		"HEAD":           func(r *http.Request) { r.Method = http.MethodHead },
		"cors":           func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") },
		"navigation":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") },
		"code and state": func(r *http.Request) { r.URL.RawQuery = "code=x&state=x"; r.RequestURI = r.URL.RequestURI() },
	}
	way := ways["plain"]
	ask := func(method, target, to, cookie string, status int) *httptest.ResponseRecorder {
		h := srv.onwardPages(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cookie != "" {
				w.Header().Set("Set-Cookie", cookie)
			}
			if to != "" {
				w.Header().Set("Location", to)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte("as written"))
		}))
		rec, req := httptest.NewRecorder(), httptest.NewRequest(method, target, nil)
		way(req)
		h.ServeHTTP(rec, req)
		return rec
	}
	unchanged := func(rec *httptest.ResponseRecorder, to string, status int) bool {
		return rec.Code == status && rec.Header().Get("Location") == to && rec.Header().Get("Refresh") == "" && rec.Body.String() == "as written"
	}
	session := srv.sessions.SessionName()
	for _, route := range everyRoute(t) {
		method, path, _ := strings.Cut(route, " ")
		if path == "/verify" {
			if rec := ask(method, own+path, app, "", http.StatusFound); !unchanged(rec, app, http.StatusFound) {
				t.Errorf("%s: %d %v, want it unchanged for the proxy", route, rec.Code, rec.Header())
			}
			continue
		}
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, to := range []string{app, "//app.example.com/", `/\app.example.com/`, own + ":8443/", "http://auth.example.com/", "///evil.example/", " //evil.example", "\t//evil.example"} {
				for _, cookie := range []string{"", "other=1; Path=/", session + "=abc; Path=/", session + "=; Path=/; Max-Age=0"} {
					if rec := ask(method, own+path, to, cookie, status); rec.Code != http.StatusOK || rec.Header().Get("Refresh") != "0;url="+to || rec.Header().Get("Location") != "" || strings.Contains(rec.Body.String(), "as written") || rec.Header().Get("Set-Cookie") != cookie {
						t.Fatalf("%s: %d to %q with %q: %d %v, want the page", route, status, to, cookie, rec.Code, rec.Header())
					}
				}
			}
			for _, to := range []string{"/welcome", own + "/welcome", own + handoffPath + "?rd=x"} {
				if rec := ask(method, own+path, to, "", status); !unchanged(rec, to, status) {
					t.Fatalf("%s: %d to %q: %d %v, want it unchanged", route, status, to, rec.Code, rec.Header())
				}
			}
		}
		if rec := ask(method, own+path, "", "", http.StatusOK); !unchanged(rec, "", http.StatusOK) {
			t.Fatalf("%s: %d %v, want it unchanged", route, rec.Code, rec.Header())
		}
		for name, w := range ways {
			if name == "HEAD" && method != http.MethodGet {
				continue
			}
			way = w
			if rec := ask(method, own+path, app, "", http.StatusFound); rec.Code != http.StatusOK || rec.Header().Get("Refresh") != "0;url="+app {
				t.Errorf("%s, asked as %s: %d %v, want the page", route, name, rec.Code, rec.Header())
			}
			way = ways["plain"]
			// The route's own answer, through the whole server, is written
			// through the rule.
			rec, req := &throughOnward{ResponseRecorder: httptest.NewRecorder()}, httptest.NewRequest(method, own+path, nil)
			w(req)
			srv.Handler().ServeHTTP(rec, req)
			staysAtHome(t, req, rec.ResponseRecorder)
			if rec.passedBy {
				t.Errorf("%s, asked as %s: the answer %d was not written through onwardPages", route, name, rec.Code)
			}
		}
	}
	// A path under /_backbar at an app's address is the app host's answer. An
	// address in no app is not, and neither is any other path there.
	for target, page := range map[string]bool{
		"https://any.example.com" + startPath:  false,
		"https://none.example.net" + startPath: true,
		"https://any.example.com/login":        true,
	} {
		rec := ask(http.MethodGet, target, "https://auth.example.net/", "", http.StatusFound)
		if (onwardTo(rec) != "") != page {
			t.Errorf("%s: %d %v, want the page: %v", target, rec.Code, rec.Header(), page)
		}
	}
}

// An ordinary sign-in and the same form sent again both go on to the
// hand-off, which ends on the page.
func TestOrdinarySignInGoesOnByThePage(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	rd := srv.handoffURL("https://any.example.com", session.StateHash("x"))
	c.postForm("/request", url.Values{"email": {"user@example.com"}, "rd": {rd}})
	form := url.Values{"code": {sender.code()}, "rd": {rd}}
	for _, n := range []string{"the sign-in", "sent again"} {
		rec := c.postForm("/verify-code", form)
		if rec.Header().Get("Location") != rd {
			t.Errorf("%s: %d to %q, want a redirect to the hand-off", n, rec.Code, rec.Header().Get("Location"))
		}
		to := onwardTo(c.get(rd, nil))
		if !strings.HasPrefix(to, "https://any.example.com"+sessionPath+"?code=") {
			t.Errorf("%s: the hand-off goes on to %q", n, to)
		}
	}
}
