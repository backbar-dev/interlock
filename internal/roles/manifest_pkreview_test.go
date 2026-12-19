package roles

// Independent review of the @passkey manifest line
// (design-docs/proposals/verified-passkeys.md, "What holds" 7: "The manifest
// line fails closed"; manifest.go: "A @passkey line is never skipped for its
// form alone").

import (
	"strings"
	"testing"
)

const pkrVault = "vault\tuser\tUser\tvault.example.com\n"

// Every line below is plainly meant to mark vault. The rule requires that no
// such line leaves vault open to an emailed-code session: either vault is
// marked, or vault is left out of the manifest (its guards then refused). A
// line that is logged as an unknown keyword or a malformed role line, and
// leaves vault declared and unmarked, fails open.
//
// EXPECTED TO FAIL for several forms against the change under review:
// parsePasskey is reached only when the first tab-separated field is exactly
// "@passkey".
func TestPkReviewEveryPasskeyLineFormFailsClosed(t *testing.T) {
	forms := map[string]string{
		"canonical":                 "@require\tvault\tpasskey\n",
		"extra field":               "@require\tvault\tpasskey\textra\n",
		"spaces around the name":    "@require\t vault \tpasskey\n",
		"space instead of tab":      "@require vault passkey\n",
		"two spaces instead of tab": "@require  vault  passkey\n",
		"trailing space on keyword": "@require \tvault\tpasskey\n",
		"leading space":             " @require\tvault\tpasskey\n",
		"leading tab":               "\t@require\tvault\tpasskey\n",
		"upper-case keyword":        "@REQUIRE\tvault\tpasskey\n",
		"upper-case app":            "@require\tVault\tpasskey\n",
		"upper-case condition":      "@require\tvault\tPasskey\n",
		"empty field before name":   "@require\t\tvault\tpasskey\n",
		"CRLF":                      "@require\tvault\tpasskey\r\n",
	}
	for name, line := range forms {
		for _, order := range []string{"after", "before"} {
			src := pkrVault + line
			if order == "before" {
				src = line + pkrVault
			}
			var logged []string
			m := ParseManifest(strings.NewReader(src), "example.com", func(f string, a ...any) { logged = append(logged, f) })
			a, declared := m.Apps["vault"]
			if declared && !a.Passkey {
				t.Errorf("%s (%s the role line): %q leaves vault declared and open to every other sign-in (log %q)", name, order, line, logged)
			}
		}
	}
}

// A @passkey line for an app whose only declared role is not "user" (so the
// app is left out) leaves no app to admit anyone: the guard is refused.
func TestPkReviewPasskeyForAnAppLeftOut(t *testing.T) {
	m := ParseManifest(strings.NewReader("vault\tadmin\tAdmin\tvault.example.com\n@require\tvault\tpasskey\n"), "example.com", nil)
	if _, ok := m.Apps["vault"]; ok {
		t.Fatal("an app without a user role was kept")
	}
	if m.Passkey("vault") || m.AnyRequiresFactor() {
		t.Error("a left-out app reports the passkey rule")
	}
}

// A second @passkey line, in any form, never clears the mark.
func TestPkReviewSecondLineNeverClears(t *testing.T) {
	m := ParseManifest(strings.NewReader(pkrVault+"@require\tvault\tpasskey\n@require\tvault\tpasskey\n@require\tnowhere\tpasskey\n@require\n"), "example.com", nil)
	if !m.Passkey("vault") {
		t.Fatal("vault lost the mark to a later line")
	}
}

// Added by the builder after the review, when the line became @require: a
// line the gateway cannot apply in full is a problem, never a silent skip.
func TestRequireLineProblems(t *testing.T) {
	for name, tc := range map[string]struct {
		line     string
		problems int
		passkey  bool
	}{
		"applied":                 {"@require\tvault\tpasskey\n", 0, true},
		"no condition":            {"@require\tvault\n", 1, false},
		"unknown condition":       {"@require\tvault\thardware-key\n", 1, false},
		"known and unknown":       {"@require\tvault\tpasskey\thardware-key\n", 1, true},
		"undeclared app":          {"@require\tvalt\tpasskey\n", 1, false},
		"no app":                  {"@require\n", 1, false},
		"the old spelling":        {"@passkey\tvault\n", 0, false},
		"twice is not a problem":  {"@require\tvault\tpasskey\n@require\tvault\tpasskey\n", 0, true},
		"two conditions one line": {"@require\tvault\tpasskey\tpasskey\n", 0, true},
	} {
		m := ParseManifest(strings.NewReader(pkrVault+tc.line), "example.com", nil)
		if len(m.Problems) != tc.problems || m.Passkey("vault") != tc.passkey {
			t.Errorf("%s: problems %q passkey %v, want %d and %v", name, m.Problems, m.Passkey("vault"), tc.problems, tc.passkey)
		}
	}
}
