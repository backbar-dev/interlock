// Regression tests from the security review of 2026-11-04: each failed
// while its finding stood.
package server

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// P7: the admin door's rd cannot leave the domain.
func TestReviewDoorRedirects(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	anon := newClient(t, srv.Handler())
	for _, rd := range []string{"https://evil.com/", "//evil.com", "https://example.com.evil.com/", "javascript:alert(1)"} {
		rec := anon.get("/totp?rd="+url.QueryEscape(rd), nil)
		t.Logf("anon rd=%q -> %d %q", rd, rec.Code, rec.Header().Get("Location"))
		if strings.Contains(rec.Header().Get("Location"), "evil.com") || strings.Contains(rec.Header().Get("Location"), "javascript") {
			t.Errorf("rd %q carried", rd)
		}
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	rec := stepUp(t, c, totpNow(t, secret, time.Now()), "https://evil.com/")
	t.Logf("after code rd=evil -> %d %q", rec.Code, rec.Header().Get("Location"))
	if strings.Contains(rec.Header().Get("Location"), "evil.com") {
		t.Error("open redirect")
	}
	nested := "https://auth.example.com/totp?rd=" + url.QueryEscape("https://auth.example.com/totp?rd="+url.QueryEscape("https://evil.com"))
	loc := "/totp?rd=" + url.QueryEscape(nested)
	for i := 0; i < 5 && loc != ""; i++ {
		rec = c.get(strings.TrimPrefix(loc, "https://auth.example.com"), nil)
		loc = rec.Header().Get("Location")
		t.Logf("hop %d -> %d %q", i, rec.Code, loc)
		if !strings.Contains(loc, "auth.example.com/totp") {
			break
		}
	}
	if strings.Contains(loc, "evil.com") {
		t.Error("open redirect via nesting")
	}
}
