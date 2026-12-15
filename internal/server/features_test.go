package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// GET /features answers in the contract's form (A10.4), naming the
// extensions this gateway implements.
func TestFeaturesAreDeclared(t *testing.T) {
	srv, _ := testServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/features", nil))
	var got struct {
		Version  int      `json:"backbar-sign-in"`
		Features []string `json:"features"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Version != 1 {
		t.Fatalf("GET /features = %d %q", rec.Code, rec.Body.String())
	}
	if !slices.Contains(got.Features, "network-readers") || slices.Contains(got.Features, "cards") != adminPages {
		t.Errorf("features %v, want network-readers, and cards in the standard build alone", got.Features)
	}
}
