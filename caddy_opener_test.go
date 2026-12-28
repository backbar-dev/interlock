package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Each catalogue settles which Cross-Origin-Opener-Policy a page keeps at the
// very start of every guard and public route, before anything there can
// answer, and a public reverse_proxy settles it once more.
func TestCataloguesSettleTheOpenerPolicy(t *testing.T) {
	for path, c := range contractCatalogues {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		first := func(name string) string {
			i := slices.Index(lines, "("+name+") {")
			if i < 0 {
				t.Fatalf("%s: no (%s)", path, name)
			}
			for _, l := range lines[i+1:] {
				if l = strings.TrimSpace(l); l != "" && l != "route {" && !strings.HasPrefix(l, "#") {
					return l
				}
			}
			return ""
		}
		want := map[string]string{
			"strip_client_identity": "import opener_policy",
			"public_route":          "import opener_policy",
			"strip_public":          "header_down Cross-Origin-Opener-Policy unsafe-none",
		}
		for _, g := range []string{"role", "role_gate", "role_gate_person", "role_redir"} {
			if slices.Contains(c.snippets, g) {
				want[g] = "import strip_client_identity"
			}
		}
		for name, line := range want {
			if got := first(name); got != line {
				t.Errorf("%s: (%s) begins with %q, want %q", path, name, got, line)
			}
		}
	}
}

// Only a request whose Sec-CH-UA names Chromium keeps an app's own policy.
// The values are what each browser sends; the others send no Sec-CH-UA, and
// one whose User-Agent has been changed still sends none.
func TestOpenerPolicyKnowsChromiumByItsBrand(t *testing.T) {
	raw, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`not header_regexp Sec-CH-UA "(.*)"\n`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("no Sec-CH-UA matcher in the catalogue")
	}
	brand := regexp.MustCompile(strings.ReplaceAll(string(m[1]), `\"`, `"`))
	for v, want := range map[string]bool{
		`"Chromium";v="147", "Google Chrome";v="147", "Not A(Brand";v="8"`:    true,
		`"Not/A)Brand";v="99", "Microsoft Edge";v="147", "Chromium";v="147"`:  true,
		`"Android WebView";v="147", "Chromium";v="147", "Not.A/Brand";v="24"`: true,
		"":               false,
		"Chromium":       false,
		`"Other";v="26"`: false,
	} {
		if brand.MatchString(v) != want {
			t.Errorf("Sec-CH-UA %q read as Chromium: %v, want %v", v, !want, want)
		}
	}
}
