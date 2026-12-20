package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// IssueSession and ReadSession put a signed envelope carrying an identity in
// the session cookie, for these tests of the envelope's purpose, signature
// and expiry, which the state and CSRF cookies rely on. The gateway's own
// session cookie carries a random token instead.
func (m *Manager) IssueSession(w http.ResponseWriter, email, groups string, now time.Time) error {
	tok, err := m.encode(typSession, Identity{Email: email, Groups: groups, Iat: now.Unix(), Auth: now.Unix(), TTL: int64(m.ttl.Seconds())}, now.Add(m.ttl))
	if err != nil {
		return err
	}
	m.writeSessionCookie(w, tok, int(m.ttl.Seconds()))
	return nil
}

func (m *Manager) ReadSession(r *http.Request, now time.Time) (*Identity, bool) {
	v, ok := m.SessionToken(r)
	if !ok {
		return nil, false
	}
	var id Identity
	if _, err := m.decodeExp(typSession, v, now, &id); err != nil {
		return nil, false
	}
	return &id, true
}

// A new token is random and is stored only as its hash.
func TestTokens(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if a == b || len(a) < 43 {
		t.Fatalf("tokens %q %q", a, b)
	}
	if string(TokenHash(a)) == a || len(TokenHash(a)) != 32 {
		t.Fatal("TokenHash is not a SHA-256")
	}
}

// A response carries at most one session cookie, and other cookies are
// kept: setting the session twice, or clearing it after setting it, leaves
// one line for the session.
func TestOneSessionCookiePerResponse(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	now := time.Unix(1_700_000_000, 0)
	rec := httptest.NewRecorder()
	http.SetCookie(rec, &http.Cookie{Name: "other", Value: "1"})
	m.SetSession(rec, "first", now.Add(time.Hour), now)
	m.SetSession(rec, "second", now.Add(time.Hour), now)
	got := rec.Header().Values("Set-Cookie")
	if len(got) != 2 || !strings.HasPrefix(got[0], "other=1") || !strings.HasPrefix(got[1], "__Host-"+SessionCookie+"=second;") {
		t.Fatalf("cookies = %v", got)
	}
	m.ClearSession(rec)
	got = rec.Header().Values("Set-Cookie")
	if len(got) != 2 || !strings.HasPrefix(got[1], "__Host-"+SessionCookie+"=;") || !strings.Contains(got[1], "Max-Age=0") {
		t.Fatalf("after clearing: %v", got)
	}
}
