package policy

import "testing"

// allKinds is the readers the catalogue's role gates name, which these
// tests judge: a Guard with no readers admits people only.
var allKinds = map[string]bool{ReaderPerson: true, ReaderNetwork: true, ReaderCard: true}

// A guard with no readers named admits people only: no network reader and
// no card (A10.2).
func TestGuardWithoutReadersAdmitsPeopleOnly(t *testing.T) {
	var g Guard
	if !g.admits(ReaderPerson) || g.admits(ReaderNetwork) || g.admits(ReaderCard) {
		t.Errorf("no readers: person %v, network %v, card %v; want person alone", g.admits(ReaderPerson), g.admits(ReaderNetwork), g.admits(ReaderCard))
	}
}
