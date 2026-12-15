// The features this gateway declares to the platform (A10.4).

package server

import (
	"encoding/json"
	"net/http"

	"github.com/backbar-dev/interlock/internal/config"
)

// features is what GET /features declares: the optional extensions of
// A10.5 this gateway implements, network readers and break-glass cards, and
// on a health-class server the second factor (A10.4). A health-class server
// admits neither networks nor cards, because every app there needs an
// approved passkey, and declares only the second factor. The demonstration
// build has no admin pages, where cards are issued, so it declares no cards.
func (s *Server) features() []string {
	if s.cfg.DataClass == config.DataClassHealth {
		return []string{"second-factor"}
	}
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
