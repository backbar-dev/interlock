package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// carry is a request to url carrying the cookies a response set.
func carry(url string, from *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest(http.MethodGet, url, nil)
	for _, c := range from.Result().Cookies() {
		if c.MaxAge >= 0 {
			r.AddCookie(c)
		}
	}
	return r
}

// A hand-off's state is found only by its own hash, at its own host, once,
// and within its lifetime.
func TestHandoffStateIsBoundAndSpentOnce(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_800_000_000, 0)
	start := httptest.NewRecorder()
	hash, err := m.StartHandoff(start, httptest.NewRequest("GET", "/", nil), "a.example.com", "/notes/1", now)
	if err != nil || !ValidStateHash(hash) {
		t.Fatalf("StartHandoff = %q, %v", hash, err)
	}
	sc := start.Header().Get("Set-Cookie")
	if !strings.HasPrefix(sc, "__Host-backbar-state=") || strings.Contains(sc, "Domain") {
		t.Fatalf("state cookie = %q", sc)
	}
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), carry("/", start), "a.example.com", StateHash("other"), now); ok {
		t.Error("another hash was accepted")
	}
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), carry("/", start), "b.example.com", hash, now); ok {
		t.Error("the state was accepted at another host")
	}
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), carry("/", start), "a.example.com", hash, now.Add(HandoffTTL)); ok {
		t.Error("an expired state was accepted")
	}
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), "a.example.com", hash, now); ok {
		t.Error("a request with no state cookie was accepted")
	}
	took := httptest.NewRecorder()
	rd, ok := m.TakeHandoff(took, carry("/", start), "a.example.com", hash, now)
	if !ok || rd != "/notes/1" {
		t.Fatalf("TakeHandoff = %q, %v", rd, ok)
	}
	if sc := took.Header().Get("Set-Cookie"); !strings.Contains(sc, "Max-Age=0") {
		t.Errorf("the spent state was not cleared: %q", sc)
	}
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), carry("/", took), "a.example.com", hash, now); ok {
		t.Error("a spent state was accepted again")
	}
}

// Several hand-offs started one after another in one browser each finish,
// up to maxHandoffs; the oldest beyond that is dropped.
func TestHandoffStateKeepsSeveralTabs(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_800_000_000, 0)
	var hashes []string
	prev := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	for i := 0; i < maxHandoffs+1; i++ {
		rec := httptest.NewRecorder()
		h, err := m.StartHandoff(rec, req, "a.example.com", "/"+string(rune('a'+i)), now)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
		prev, req = rec, carry("/", rec)
	}
	_ = prev
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), req, "a.example.com", hashes[0], now); ok {
		t.Error("the oldest hand-off beyond the limit was kept")
	}
	for i, h := range hashes[1:] {
		if rd, ok := m.TakeHandoff(httptest.NewRecorder(), req, "a.example.com", h, now); !ok || rd != "/"+string(rune('b'+i)) {
			t.Errorf("hand-off %d: %q, %v", i+1, rd, ok)
		}
	}
}

// A state cookie signed with another key, or forged, holds nothing.
func TestHandoffStateRefusesAForgedCookie(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	other := NewManager([]byte("another secret, 32 bytes long..."), time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_800_000_000, 0)
	rec := httptest.NewRecorder()
	hash, _ := other.StartHandoff(rec, httptest.NewRequest("GET", "/", nil), "a.example.com", "/", now)
	if _, ok := m.TakeHandoff(httptest.NewRecorder(), carry("/", rec), "a.example.com", hash, now); ok {
		t.Error("a state cookie signed with another key was accepted")
	}
}
