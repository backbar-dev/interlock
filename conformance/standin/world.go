package standin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/backbar-dev/interlock/conformance"
)

// Server is a stand-in served over HTTP, and the suite's World.
type Server struct {
	*Standin
	ts *httptest.Server
}

// URL is the base URL of the stand-in.
func (s *Server) URL() string { return s.ts.URL }

// Close stops the server.
func (s *Server) Close() { s.ts.Close() }

// Members asks the copy's DIRECTORY_URL, /_directory on its address, for the
// members of a group.
func (s *Server) Members(app, token, group string) ([]string, error) {
	addr := ""
	for _, a := range s.opts.Apps {
		if a.Name == app {
			addr = a.Address
		}
	}
	req, err := http.NewRequest("GET", s.ts.URL+"/_directory?group="+url.QueryEscape(group), nil)
	if err != nil {
		return nil, err
	}
	req.Host = addr
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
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
