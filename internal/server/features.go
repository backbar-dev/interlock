// The features this gateway declares to the platform (A10.4).

package server

import (
	"encoding/json"
	"net/http"
)

// features is what GET /features declares: the optional extensions of
// A10.5 this gateway implements, network readers and break-glass cards.
// The demonstration build has no admin pages, where cards are issued, so it
// declares none.
func (s *Server) features() []string {
	f := []string{"network-readers"}
	if adminPages {
		f = append(f, "cards")
	}
	return f
}

// handleFeatures answers GET /features where /verify is answered, with
// {"backbar-sign-in": 1, "features": [...]}. Machine asks at each deploy,
// and the conformance suite asks before its cases. The answer names no
// person and no setting.
func (s *Server) handleFeatures(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Version  int      `json:"backbar-sign-in"`
		Features []string `json:"features"`
	}{1, s.features()})
}
