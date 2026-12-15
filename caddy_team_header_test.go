package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/guardcontract"
)

// Teams have been removed from Backbar, but every shipped catalogue still
// deletes a client's Remote-Team and Remote-Tenant, in the helper that // retired-term-ok
// strips a request before a guard (request_header) and in the one that
// strips a public route (header_up), so that an app written for an earlier
// release can never read a forged one. The contract's own text holds both too.
func TestCataloguesStripBothTeamHeaderNames(t *testing.T) {
	helpers := []struct{ snippet, directive string }{
		{"strip_client_identity", "request_header"},
		{"strip_public", "header_up"},
	}
	for path := range contractCatalogues {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, h := range helpers {
			header := "(" + h.snippet + ") {"
			start := strings.Index(text, "\n"+header+"\n")
			if start < 0 {
				t.Errorf("%s: no %s", path, header)
				continue
			}
			block := text[start:start+1+strings.Index(text[start+1:], "\n}\n")] + "\n"
			for _, name := range []string{"Remote-Team", "Remote-Tenant"} {
				if !strings.Contains(block, "\t"+h.directive+" -"+name+"\n") {
					t.Errorf("%s: %s does not delete a client's %s with %s", path, header, name, h.directive)
				}
			}
		}
	}
	canon, err := guardcontract.Canonical(4)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range helpers {
		for _, name := range []string{"Remote-Team", "Remote-Tenant"} {
			if !slices.Contains(canon[h.snippet], h.directive+" -"+name) {
				t.Errorf("guard contract 4: (%s) does not delete %s with %s", h.snippet, name, h.directive)
			}
		}
	}
}
