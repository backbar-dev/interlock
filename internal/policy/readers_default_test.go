package policy

import "testing"

// allKinds is the readers the catalogue's role gates name, which these
// tests judge: a Guard with no readers admits people only.
var allKinds = map[string]bool{ReaderPerson: true, ReaderNetwork: true, ReaderCard: true}

// A guard with no readers named admits people only: no network reader and
// no card (A10.2).
func TestGuardWithoutReadersAdmitsPeopleOnly(t *testing.T) {
	var g Guard
	if !g.Admits(ReaderPerson) || g.Admits(ReaderNetwork) || g.Admits(ReaderCard) {
		t.Errorf("no readers: person %v, network %v, card %v; want person alone", g.Admits(ReaderPerson), g.Admits(ReaderNetwork), g.Admits(ReaderCard))
	}
}

// A person requirement can only remove readers. It must never admit a
// signed-in person on a route restricted to another kind of reader.
func TestPersonGuardRestrictsReaders(t *testing.T) {
	for _, test := range []struct {
		name    string
		readers map[string]bool
		person  bool
	}{
		{"old guard", nil, true},
		{"current guard", map[string]bool{ReaderPerson: true}, true},
		{"all readers", allKinds, true},
		{"no readers", map[string]bool{}, false},
		{"network and card", map[string]bool{ReaderCard: true, ReaderNetwork: true}, false},
	} {
		g := Guard{Person: true, Readers: test.readers}
		if g.Admits(ReaderPerson) != test.person || g.Admits(ReaderCard) || g.Admits(ReaderNetwork) {
			t.Errorf("%s: want person %v, no card or network", test.name, test.person)
		}
	}
}
