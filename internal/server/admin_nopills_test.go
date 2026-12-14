package server

import (
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// roundAllowed names the rules that may be fully rounded, each with its reason.
// A badge, chip, count or tag is never one of them: those are square, with the
// pack's small radius, or a plain bb-kind word.
var roundAllowed = map[string]string{
	"admin_base.html|.me .av":                  "the administrator's avatar is a circle",
	"admin_base.html|.sx-ic.person":            "a person's avatar in the search results is a circle",
	"admin_cards_parts.html|.steps i":          "a numbered step marker is a circle, not a label",
	"admin_cards_parts.html|.fsec h2 span":     "a numbered section marker is a circle, not a label",
	"admin_cards_parts.html|.choice .r":        "a radio button is a circle",
	"admin_groups_css.html|.fsec h2 span.step": "a numbered section marker is a circle, not a label",
	"admin_groups_css.html|.choice .r":         "a radio button is a circle",
	"admin_groups_css.html|.gattn i":           "an 8 pixel status pip is a dot, not a label",
	"admin_give.html|.fl-ic.person":            "a person's avatar is a circle",
	"admin_roles_parts.html|.attn i":           "an 8 pixel status pip is a dot, not a label",
	"admin_roles_parts.html|.rstrip i":         "an 8 pixel status pip is a dot, not a label",
}

var (
	radiusRule = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	radiusDecl = regexp.MustCompile(`(?i)border-radius\s*:\s*([^;}"]*)`)
	numberUnit = regexp.MustCompile(`^([0-9.]+)(px|%|em|rem|vmax|vmin|vh|vw)?$`)
)

// fullyRounded reports whether a border-radius value makes a pill or a circle:
// a huge length, a viewport unit, or half or more.
func fullyRounded(v string) bool {
	for _, f := range strings.Fields(strings.ToLower(v)) {
		if strings.HasPrefix(f, "var(") || f == "/" {
			continue
		}
		m := numberUnit.FindStringSubmatch(f)
		if m == nil {
			continue
		}
		n, _ := strconv.ParseFloat(m[1], 64)
		switch m[2] {
		case "%":
			if n >= 50 {
				return true
			}
		case "vmax", "vmin", "vh", "vw":
			return true
		case "px", "":
			if n >= 100 {
				return true
			}
		case "em", "rem":
			if n >= 5 {
				return true
			}
		}
	}
	return false
}

// roundFaults are the rules of src, a template or stylesheet called name, that
// are fully rounded and not on the allowlist.
func roundFaults(name, src string) []string {
	var out []string
	src = sidewaysComment.ReplaceAllString(src, "")
	for _, rule := range radiusRule.FindAllStringSubmatch(src, -1) {
		sel := strings.Join(strings.Fields(rule[1]), " ")
		if i := strings.LastIndex(sel, "}"); i >= 0 {
			sel = strings.TrimSpace(sel[i+1:])
		}
		for _, d := range radiusDecl.FindAllStringSubmatch(rule[2], -1) {
			if !fullyRounded(d[1]) {
				continue
			}
			if _, ok := roundAllowed[name+"|"+sel]; !ok {
				out = append(out, name+": "+sel+" is fully rounded ("+strings.TrimSpace(d[1])+"); square it or make it a bb-kind")
			}
		}
	}
	for _, attr := range regexp.MustCompile(`style="([^"]*)"`).FindAllStringSubmatch(src, -1) {
		for _, d := range radiusDecl.FindAllStringSubmatch(attr[1], -1) {
			if fullyRounded(d[1]) {
				out = append(out, name+": an inline style is fully rounded ("+strings.TrimSpace(d[1])+")")
			}
		}
	}
	return out
}

// No admin template or stylesheet sets a fully rounded radius, apart from the
// short list of avatars, markers and pips.
func TestNoPillsInAdminPages(t *testing.T) {
	entries, err := fs.ReadDir(templatesFS, "templates")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "admin_") {
			continue
		}
		b, err := fs.ReadFile(templatesFS, "templates/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		n++
		for _, f := range roundFaults(e.Name(), string(b)) {
			t.Error(f)
		}
	}
	if n < 25 {
		t.Fatalf("scanned only %d admin templates", n)
	}
	// Every allowance is still in use, so the list cannot go stale.
	for key := range roundAllowed {
		file, sel, _ := strings.Cut(key, "|")
		b, _ := fs.ReadFile(templatesFS, "templates/"+file)
		if !strings.Contains(string(b), strings.Fields(sel)[len(strings.Fields(sel))-1]) {
			t.Errorf("the allowance %q matches nothing", key)
		}
	}
	// The check is held to planted faults.
	for _, bad := range []string{
		".pill { border-radius: 999px; }", ".chip { border-radius: 100vmax; }", ".n { border-radius: 9999px }",
		".tag { border-radius: 50%; }", `<span style="border-radius:999px">`,
	} {
		if len(roundFaults("x.html", bad)) == 0 {
			t.Errorf("%q was not found", bad)
		}
	}
	for _, good := range []string{".n { border-radius: var(--brand-radius-s); }", ".card { border-radius: 12px; }", ".a { border-radius: 4px 4px 0 0; }"} {
		if f := roundFaults("x.html", good); len(f) != 0 {
			t.Errorf("%q was reported: %v", good, f)
		}
	}
}
