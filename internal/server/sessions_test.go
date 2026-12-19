package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// mintSession starts a session as the gateway would at sign-in, and returns
// a client holding its cookie.
func mintSession(t testing.TB, srv *Server, id session.Identity, ttl time.Duration) *client {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := srv.startSession(rec, httptest.NewRequest("GET", "/", nil), id, ttl, srv.now()); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	return c
}

// adminRemovesPasskeys removes every passkey of email from the access page,
// as an administrator would.
func adminRemovesPasskeys(t *testing.T, srv *Server, sender *captureSender, email string) {
	t.Helper()
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := adminCSRF(t, admin, "/admin/access?email="+email)
	if rec := admin.postForm("/admin/passkeys/remove", url.Values{"csrf": {csrf}, "email": {email}}); rec.Code != http.StatusFound {
		t.Fatalf("admin remove passkeys: %d", rec.Code)
	}
}

func clientWith(t *testing.T, srv *Server, ck *http.Cookie) *client {
	c := newClient(t, srv.Handler())
	c.cookies[ck.Name] = ck
	return c
}

func liveCount(srv *Server, email string) int { return len(srv.liveSessionsNow(email, srv.now())) }

// waitNotice waits for a message to an administrator whose subject is
// subject; the notices are sent off the request.
func waitNotice(t *testing.T, sender *captureSender, to, subject string) email.Message {
	t.Helper()
	// Generous, so a loaded machine under -race cannot make it flake; a
	// notice that is never sent still fails.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		sender.mu.Lock()
		for _, m := range sender.notices {
			if m.To == to && m.Subject == subject {
				sender.mu.Unlock()
				return m
			}
		}
		sender.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no notice %q to %s", subject, to)
	return email.Message{}
}

// The Sessions page lists each session with its kind, times and device;
// signing out one session ends only that one; signing out everyone ends every
// session but the administrator's own. Each action is confirmed in place,
// audited and emailed to the other administrators.
func TestAdminSessionsPage(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AdminEmails = []string{"admin@example.com", "other@example.com"}
	})
	anyGuard(t, srv)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	phoneUA := map[string]string{"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"}
	sender.reset()
	phone.do(withHeaders(httptest.NewRequest(http.MethodPost, "/request", strings.NewReader("email=amy%40example.com")), phoneUA))
	phone.do(withHeaders(httptest.NewRequest(http.MethodPost, "/verify-code", strings.NewReader("code="+sender.code())), phoneUA))
	loginAs(t, laptop, sender, "amy@example.com", nil)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)

	page := admin.get(sessionsPath+"?email=amy@example.com", nil).Body.String()
	for _, want := range []string{"amy@example.com is signed in on two browsers.", "Safari on iPhone", msgSessDeviceUnknown, msgSessKindStaff, msgSessSignOutPerson} {
		if !strings.Contains(page, want) {
			t.Errorf("the Sessions page does not show %q", want)
		}
	}
	var phoneRow store.Session
	for _, x := range srv.liveSessionsNow("amy@example.com", srv.now()) {
		if x.Device == "Safari on iPhone" {
			phoneRow = x
		}
	}
	ask := admin.get(sessionsPath+"?email=amy@example.com&confirm=one&id="+strconv.FormatInt(phoneRow.ID, 10), nil).Body.String()
	if !strings.Contains(ask, "Once you sign out this session, amy@example.com needs to sign in again on Safari on iPhone.") || !strings.Contains(ask, `action="/admin/sessions/end-one"`) {
		t.Fatal("signing out a session is not confirmed in place")
	}
	csrf := adminCSRF(t, admin, sessionsPath+"?confirm=everyone")
	if rec := admin.postForm("/admin/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(phoneRow.ID, 10)}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound || rec.Header().Get("Location") != sessionsPath+"?email=amy%40example.com" {
		t.Fatalf("sign out one: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(admin.get(sessionsPath+"?email=amy@example.com", nil).Body.String(), "The session has ended.") {
		t.Error("the page does not confirm the session has ended")
	}
	if verifyAny(t, srv, phone).Code != http.StatusFound || verifyAny(t, srv, laptop).Code != http.StatusOK {
		t.Fatal("signing out one session did not end exactly that session")
	}
	waitNotice(t, sender, "other@example.com", "A session of amy@example.com has ended")

	// Sign out everyone, from the confirmation.
	if !strings.Contains(admin.get(sessionsPath+"?confirm=everyone", nil).Body.String(), msgSessAskEveryone) {
		t.Fatal("sign out everyone is not confirmed in place")
	}
	if rec := admin.postForm("/admin/sessions/end-all", url.Values{"csrf": {csrf}}); rec.Code != http.StatusFound {
		t.Fatalf("sign out everyone: %d", rec.Code)
	}
	if verifyAny(t, srv, laptop).Code != http.StatusFound {
		t.Error("sign out everyone left a session")
	}
	if got := admin.get(sessionsPath, nil); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Everyone except you has been signed out.") || !strings.Contains(got.Body.String(), msgSessThisBrowser) {
		t.Errorf("after sign out everyone, the administrator's page = %d", got.Code)
	}
	waitNotice(t, sender, "other@example.com", msgSessSubjectAll)
	events, _ := srv.store.ListAdminEvents(context.Background(), 20, 0)
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Action] = true
	}
	if !seen[store.AdminActionSessionEnd] || !seen[store.AdminActionSessionsEndAll] {
		t.Errorf("the actions were not audited: %v", seen)
	}
	// The administrator's own session continues under a new row, so the
	// form token from before is refused and the page gives a new one.
	if rec := admin.postForm("/admin/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(phoneRow.ID, 10)}}); rec.Code != http.StatusForbidden {
		t.Fatalf("a form token from before sign out everyone: %d, want 403", rec.Code)
	}
	csrf = adminCSRF(t, admin, sessionsPath+"?confirm=everyone")
	// A session that has already ended is reported, not acted on.
	if rec := admin.postForm("/admin/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(phoneRow.ID, 10)}}); rec.Code != http.StatusFound {
		t.Fatal(rec.Code)
	}
	if !strings.Contains(admin.get(sessionsPath, nil).Body.String(), "The session had already ended") {
		t.Error("an ended session was not reported as already ended")
	}
}

func withHeaders(r *http.Request, h map[string]string) *http.Request {
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return r
}

// Signing out ends the session on the gateway: a copy of the cookie taken
// before no longer works.
func TestSignOutEndsTheSessionNotOnlyTheCookie(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	copied := clientWith(t, srv, c.cookies[session.SessionCookie])
	// Give the copy a working app cookie first. After sign-out check the
	// guard itself, before a hand-off can hide a missed revocation.
	if rec := verifyAny(t, srv, copied); rec.Code != http.StatusOK {
		t.Fatalf("before sign-out = %d", rec.Code)
	}
	copied.noHandoff = true
	if rec := c.postForm("/_backbar/sign-out", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("sign out = %d", rec.Code)
	}
	if rec := verifyAny(t, srv, copied); rec.Code != http.StatusFound {
		t.Fatalf("a copy of a signed-out cookie still works: %d", rec.Code)
	}
}

// Sessions survive a restart; the database holds only the token's hash; the
// last-seen time is written at most every few minutes; expired rows are
// deleted.
func TestSessionLifecycle(t *testing.T) {
	srv, sender := testServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	token := c.cookies[session.SessionCookie].Value
	rows, _ := srv.store.ListSessions(context.Background(), start)
	if len(rows) != 1 || string(rows[0].Hash) == token || string(rows[0].Hash) != string(session.TokenHash(token)) {
		t.Fatal("the database does not hold only the token's hash")
	}

	srv.now = func() time.Time { return start.Add(2 * time.Minute) }
	verifyAny(t, srv, c)
	rows, _ = srv.store.ListSessions(context.Background(), start)
	if !rows[0].LastSeen.Equal(start.Truncate(time.Second)) {
		t.Errorf("last seen written after two minutes: %s", rows[0].LastSeen)
	}
	srv.now = func() time.Time { return start.Add(6 * time.Minute) }
	verifyAny(t, srv, c)
	rows, _ = srv.store.ListSessions(context.Background(), start)
	if rows[0].LastSeen.Unix() != start.Add(6*time.Minute).Unix() {
		t.Errorf("last seen not written after six minutes: %s", rows[0].LastSeen)
	}

	// A restart: a new gateway on the same database.
	again, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	again.now = srv.now
	h := newClient(t, again.Handler())
	h.cookies = c.cookies
	if rec := h.get("/verify", anyGuard(t, again)); rec.Code != http.StatusOK {
		t.Fatalf("a session did not survive a restart: %d", rec.Code)
	}

	// Past its expiry the session is refused, and a later sign-in deletes it.
	srv.now = func() time.Time { return start.Add(3 * time.Hour) }
	if verifyAny(t, srv, c).Code != http.StatusFound {
		t.Fatal("an expired session was admitted")
	}
	loginAs(t, newClient(t, srv.Handler()), sender, "bob@example.com", nil)
	all, _ := srv.store.ListSessions(context.Background(), time.Unix(0, 0))
	for _, x := range all {
		if x.Email == "amy@example.com" {
			t.Error("an expired session was not deleted")
		}
	}
}

// With the database unavailable, existing sessions are still read, from
// memory. (Whether a request is then admitted is for the role data, which
// behaves as before.)
func TestDatabaseUnavailable(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	srv.store.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(c.cookies[session.SessionCookie])
	if _, ok := srv.readSession(req, srv.now()); !ok {
		t.Error("a session could not be read while the database was unavailable")
	}
}

// storePasskey stores a passkey for email and returns its ID.
func storePasskey(t *testing.T, srv *Server, email string) int64 {
	t.Helper()
	id, err := srv.store.CreatePasskey(context.Background(), store.Passkey{
		Email: email, CredentialID: []byte("cred-" + email + strconv.Itoa(int(time.Now().UnixNano()))), Alg: -7, PublicKey: []byte("key"), UserHandle: []byte("h"), Label: "Phone",
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func readWith(srv *Server, ck *http.Cookie) (*session.Identity, bool) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(ck)
	return srv.readSession(req, srv.now())
}

// racingStore runs hook once, just after a conversion reads the cutoffs.
type racingStore struct {
	store.Store
	hook func()
}

func (r *racingStore) ListSessionCutoffs(ctx context.Context) (map[string]int64, error) {
	m, err := r.Store.ListSessionCutoffs(ctx)
	if h := r.hook; h != nil {
		r.hook = nil
		h()
	}
	return m, err
}

// failingStore fails the cutoff write while fail is set.
type failingStore struct {
	store.Store
	fail bool
}

func (f *failingStore) EndSessionsBefore(ctx context.Context, key string, at time.Time) error {
	if f.fail {
		return context.DeadlineExceeded
	}
	return f.Store.EndSessionsBefore(ctx, key, at)
}

// When the sessions a passkey started cannot be ended, the person is told and
// the passkey is kept, so removing it again works; nothing is lost.
func TestPasskeyRemovalFailureIsNotLost(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, _ := pkServer(t, nil)
	fs := &failingStore{Store: srv.store}
	srv.store = fs
	pk := storePasskey(t, srv, "user@example.com")
	owner := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user"}, time.Hour)
	thief := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user", PK: pk}, time.Hour)
	remove := func() int {
		csrf := extractCSRF(t, owner.get("/passkeys", phone).Body.String())
		return owner.postWith("/passkeys/"+strconv.FormatInt(pk, 10)+"/remove", url.Values{"csrf": {csrf}}, phone).Code
	}
	fs.fail = true
	if code := remove(); code != http.StatusInternalServerError {
		t.Fatalf("a failed removal answered %d", code)
	}
	if _, ok, _ := srv.store.GetPasskey(context.Background(), pk); !ok {
		t.Fatal("the passkey was removed although its sessions were not ended")
	}
	fs.fail = false
	if code := remove(); code != http.StatusFound {
		t.Fatalf("removing again: %d", code)
	}
	if verifyAny(t, srv, thief).Code != http.StatusFound {
		t.Error("the passkey's session survived its removal")
	}
	if _, ok, _ := srv.store.GetPasskey(context.Background(), pk); ok {
		t.Error("the passkey was not removed on the second try")
	}
}

// A sign-in already under way when its passkey or card goes starts no
// session.
func TestSignInRacingARemovalStartsNothing(t *testing.T) {
	srv, _ := testServer(t)
	pk := storePasskey(t, srv, "amy@example.com")
	srv.store.DeletePasskey(context.Background(), "amy@example.com", pk)
	err := srv.startSession(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), session.Identity{Email: "amy@example.com", Groups: "user", PK: pk}, time.Hour, srv.now())
	if !errors.Is(err, errGrantGone) {
		t.Errorf("a session started with a removed passkey: %v", err)
	}
	err = srv.startSession(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), session.Identity{Email: "breakglass:X", Groups: "bg", Kind: session.KindBreakGlass, Card: 999}, time.Hour, srv.now())
	if !errors.Is(err, errGrantGone) {
		t.Errorf("a session started with a card that does not exist: %v", err)
	}
	if n := len(srv.liveSessionsNow("", srv.now())); n != 0 {
		t.Errorf("%d sessions started", n)
	}
}

// A session that has been ended stays ended after a restart.
func TestRevocationSurvivesRestart(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if _, err := srv.endSessionsWhere(context.Background(), func(x *store.Session) bool { return x.Email == "amy@example.com" }); err != nil {
		t.Fatal(err)
	}
	again, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := readWith(again, c.cookies[session.SessionCookie]); ok {
		t.Error("an ended session came back after a restart")
	}
}

// Signing everyone out gives the administrator's own session a new token, so
// a copy of their cookie ends with everyone else's.
func TestSignOutEveryoneRotatesTheAdministratorsToken(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	stolen := clientWith(t, srv, admin.cookies[session.SessionCookie])
	csrf := adminCSRF(t, admin, sessionsPath+"?confirm=everyone")
	if rec := admin.postForm("/admin/sessions/end-all", url.Values{"csrf": {csrf}}); rec.Code != http.StatusFound {
		t.Fatalf("sign out everyone: %d", rec.Code)
	}
	if rec := stolen.get(sessionsPath, nil); rec.Code == http.StatusOK {
		t.Error("a copy of the administrator's cookie survived sign out everyone")
	}
	if rec := admin.get(sessionsPath, nil); rec.Code != http.StatusOK {
		t.Errorf("the administrator was signed out: %d", rec.Code)
	}
	if n := liveCount(srv, "admin@example.com"); n != 1 {
		t.Errorf("%d administrator sessions, want 1", n)
	}
}

// Passing the admin second step starts a new session under a new token and
// deletes the one before, keeping the sign-in time.
func TestAdminStepStartsANewSession(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) { c.TOTPEnabled = true })
	codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	before := c.cookies[session.SessionCookie]
	first, _ := readWith(srv, before)
	door := c.get("/totp", nil).Body.String()
	if rec := c.postForm("/totp", url.Values{"code": {codes.next(t)}, "csrf": {extractCSRF(t, door)}}); rec.Code != http.StatusFound {
		t.Fatalf("admin door: %d", rec.Code)
	}
	after := c.cookies[session.SessionCookie]
	if after.Value == before.Value {
		t.Fatal("the admin step kept the old token")
	}
	if _, ok := readWith(srv, before); ok {
		t.Error("the session before the admin step still works")
	}
	got, ok := readWith(srv, after)
	if !ok || !got.TOTP || got.Auth != first.Auth || got.SID == first.SID {
		t.Errorf("after the admin step: %+v (before %+v)", got, first)
	}
	if n := liveCount(srv, "admin@example.com"); n != 1 {
		t.Errorf("%d sessions after the admin step, want 1", n)
	}
}

// touchCounter counts last-seen writes, and fails them.
type touchCounter struct {
	store.Store
	n int
}

func (c *touchCounter) TouchSession(ctx context.Context, id int64, at time.Time) error {
	c.n++
	return context.DeadlineExceeded
}

// A failed last-seen write is not tried again at every request.
func TestFailedLastSeenIsNotRetriedEveryRequest(t *testing.T) {
	srv, sender := testServer(t)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	tc := &touchCounter{Store: srv.store}
	srv.store = tc
	srv.now = func() time.Time { return start.Add(6 * time.Minute) }
	for i := 0; i < 5; i++ {
		readWith(srv, c.cookies[session.SessionCookie])
	}
	if tc.n != 1 {
		t.Errorf("%d last-seen writes, want 1", tc.n)
	}
}
