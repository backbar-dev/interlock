package authz

import "testing"

// BaseAddress is the one form in which the standing of an address is stored
// and compared: trimmed, in lower case, with any +tag removed.
func TestBaseAddress(t *testing.T) {
	for in, want := range map[string]string{
		"amy@example.com":              "amy@example.com",
		"  Amy@Example.COM ":           "amy@example.com",
		"amy+work@example.com":         "amy@example.com",
		"amy+a+b@example.com":          "amy@example.com",
		"AMY+Work@EXAMPLE.com":         "amy@example.com",
		"+tag@example.com":             "+tag@example.com",
		"amy+@example.com":             "amy@example.com",
		"breakglass:Ward 4":            "breakglass:ward 4",
		"everyone":                     "everyone",
		"first.last+x@sub.example.com": "first.last@sub.example.com",
		"+a+b@example.com":             "+a@example.com",
		"+@example.com":                "+@example.com",
		"++a@example.com":              "+@example.com",
		"":                             "",
	} {
		if got := BaseAddress(in); got != want {
			t.Errorf("BaseAddress(%q) = %q, want %q", in, got, want)
		}
	}
}
