package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// oldNamesEnd is when the transition to the __Secure- name of the sign-out
// mark ends. The session cookie has no old name any more: it is
// __Host-backbar-session, host-only, at the sign-in host and every app
// address (A10.3).
var oldNamesEnd = time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)

// A reminder: after oldNamesEnd this test fails until the transition is
// removed. Remove the old mark in MarkSignedOut and LatestSignedOut, and
// this test; row G74 says what goes. Check first that every site reads
// __Secure-vps_signed_out; if not, move the date.
func TestOldCookieNamesAreRemovedAfter30June2027(t *testing.T) {
	if time.Now().After(oldNamesEnd) {
		t.Fatal("the old sign-out mark name was to be removed after 30 June 2027; see the comment on this test")
	}
}

// cookies is a request carrying the given cookies, in order.
func cookies(pairs ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for i := 0; i+1 < len(pairs); i += 2 {
		r.AddCookie(&http.Cookie{Name: pairs[i], Value: pairs[i+1]})
	}
	return r
}

// rawCookie is a request carrying each line as its own Cookie header, as
// written.
func rawCookie(lines ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, l := range lines {
		r.Header.Add("Cookie", l)
	}
	return r
}

const hostSession = "__Host-" + SessionCookie

// Under TLS the session cookie is __Host-backbar-session, and its name is
// compared exactly, with case. A name in another case is another cookie,
// neither read nor counted; the name twice, or the name with white space
// around it, is no session; the earlier names are not read at all.
func TestSessionCookieNamesUnderTLS(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	if m.SessionName() != hostSession {
		t.Fatalf("SessionName = %q", m.SessionName())
	}
	cases := []struct {
		what  string
		r     *http.Request
		token string // "" for no session
		one   bool   // HasOneSessionCookie
	}{
		{"the name alone", cookies(hostSession, "tok"), "tok", true},
		{"the name in lower case beside it", cookies(hostSession, "tok", "__host-backbar-session", "tok"), "tok", true},
		{"the name in upper case beside it", rawCookie("__HOST-backbar-session=x; " + hostSession + "=tok"), "tok", true},
		{"the name in another case alone", cookies("__host-backbar-session", "tok"), "", false},
		{"the name twice", cookies(hostSession, "a", hostSession, "b"), "", false},
		{"the name twice holding one token", cookies(hostSession, "a", hostSession, "a"), "", false},
		{"the name twice on two Cookie lines", rawCookie(hostSession+"=a", hostSession+"=b"), "", false},
		{"a space before the =", rawCookie(hostSession + " =tok"), "", false},
		{"a space before the = beside the real one", rawCookie(hostSession + "=tok; " + hostSession + " =x"), "", false},
		{"the name with no =", rawCookie(hostSession + "; other=1"), "", false},
		{"the earlier __Secure- name", cookies("__Secure-vps_auth_session", "old"), "", false},
		{"the earlier plain name", cookies("vps_auth_session", "old"), "", false},
		{"the name without its prefix", cookies(SessionCookie, "plain"), "", false},
		{"an empty value", cookies(hostSession, ""), "", true},
	}
	for _, c := range cases {
		token, ok := m.SessionToken(c.r)
		if token != c.token || ok != (c.token != "") {
			t.Errorf("%s: SessionToken = %q, %v; want %q", c.what, token, ok, c.token)
		}
		if got := m.HasOneSessionCookie(c.r); got != c.one {
			t.Errorf("%s: HasOneSessionCookie = %v, want %v", c.what, got, c.one)
		}
	}
}

// Without TLS (development) there is one name, the plain one.
func TestSessionCookieNameWithoutTLS(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", false)
	if m.SessionName() != SessionCookie {
		t.Fatalf("SessionName = %q", m.SessionName())
	}
	if tok, ok := m.SessionToken(cookies(SessionCookie, "plain")); !ok || tok != "plain" {
		t.Errorf("the plain name: %q, %v", tok, ok)
	}
	if tok, ok := m.SessionToken(cookies(hostSession, "prefixed")); ok {
		t.Errorf("the __Host- name was read without TLS: %q", tok)
	}
	if _, ok := m.SessionToken(cookies(SessionCookie, "a", SessionCookie, "b")); ok {
		t.Error("two plain cookies were read")
	}
}

// The sign-out mark is read under either name, and the latest wins.
func TestLatestSignedOutReadsBothNames(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	cases := []struct {
		r    *http.Request
		want int64
	}{
		{cookies(), 0},
		{cookies(SignedOutCookie, "100"), 100},
		{cookies("__Secure-"+SignedOutCookie, "200"), 200},
		{cookies("__Secure-"+SignedOutCookie, "200", SignedOutCookie, "300"), 300},
		{cookies(SignedOutCookie, "300", "__Secure-"+SignedOutCookie, "200", SignedOutCookie, "junk"), 300},
		{cookies("__Host-"+SignedOutCookie, "900"), 0},
	}
	for i, c := range cases {
		if got := m.LatestSignedOut(c.r); got != c.want {
			t.Errorf("case %d: LatestSignedOut = %d, want %d", i, got, c.want)
		}
	}
	plain := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", false)
	if got := plain.LatestSignedOut(cookies("__Secure-"+SignedOutCookie, "200", SignedOutCookie, "100")); got != 100 {
		t.Errorf("without TLS, LatestSignedOut = %d, want the plain name's 100", got)
	}
}
