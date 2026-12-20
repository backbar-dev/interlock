package standin

import (
	"net/http"
	"net/http/httptest"

	"github.com/backbar-dev/interlock/conformance"
)

// Server is a stand-in served over HTTP, and the suite's World.
type Server struct {
	*Standin
	ts, members *httptest.Server
}

// URL is the base URL of the stand-in.
func (s *Server) URL() string { return s.ts.URL }

// Close stops both listeners.
func (s *Server) Close() {
	if s.members != nil {
		s.members.Close()
	}
	s.ts.Close()
}

// MembersURL exposes the members listener to the directory case alone.
func (s *Server) MembersURL(_ string) string {
	if s.members == nil {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/groups/{group}/members", s.directory)
		s.members = httptest.NewServer(mux)
	}
	return s.members.URL
}

// Serve starts a stand-in for a fixture. Network readers and cards are
// declared when the flags say so, and the mutations are applied.
func Serve(f conformance.Fixture, network, cards bool, mutations ...string) *Server {
	o := Options{
		Domain:         f.Domain,
		Idle:           f.Idle,
		Absolute:       f.Absolute,
		RoleChange:     f.RoleChange,
		Health:         f.Health,
		NetworkReaders: network,
		Cards:          cards,
		Directory:      true,
		Mutations:      mutations,
	}
	for _, a := range f.Apps {
		o.Apps = append(o.Apps, App{Name: a.Name, Address: a.Address, CardRoles: a.CardRoles})
	}
	s := New(o)
	return &Server{Standin: s, ts: httptest.NewServer(s)}
}

// Config returns a suite configuration that starts a new stand-in for each
// case.
func Config(health, network, cards bool, mutations ...string) conformance.Config {
	f := conformance.DefaultFixture()
	f.Health = health
	return conformance.Config{
		Fixture: f,
		NewWorld: func(t conformance.T, f conformance.Fixture) conformance.World {
			return Serve(f, network, cards, mutations...)
		},
	}
}
