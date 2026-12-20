package server

import (
	"strings"
	"testing"
)

// The sign-out page carries the owner-approved wording.
func TestSessionOptionsWording(t *testing.T) {
	standardOnly(t)
	_, c := signedInAtTwo(t)
	body := c.get(sessionOptionsPath, nil).Body.String()
	for _, want := range []string{
		"<title>Sign out",
		"<h1>Sign out</h1>",
		"You are signed in as <strong>amy@example.com</strong>. You can sign out on this device, or on every device.",
		`<button type="submit">Sign out on this device</button>`,
		`<button type="submit" class="secondary">Sign out on every device</button>`,
		`<a href="/welcome">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the sign-out page does not carry %q", want)
		}
	}
	if strings.Contains(body, "Sign out?") || strings.Contains(body, "You're signed in") {
		t.Error("the sign-out page keeps the old wording")
	}
}
