package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

// The words of the logs are not part of deploy/data.json (cmd/dataformat,
// notStored), because a release shows a word that a later one wrote as it
// is. This holds every page that reads a log to that.
func TestUnknownLogWordsAreShown(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	ctx, at := context.Background(), time.Now().Add(-time.Hour)
	id, err := srv.store.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Ward desk", App: "planka", Role: store.RoleUser,
		TokenEnc: "x", TokenHash: "h", Status: store.BreakGlassActive, CreatedAt: at, UpdatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		srv.store.RecordAuthEvent(ctx, store.AuthEvent{Email: "amy@example.com", EventType: "later-step", Outcome: "later-outcome", CreatedAt: at}),
		srv.store.RecordAdminEvent(ctx, store.AdminEvent{Actor: "admin@example.com", Action: "later-action", Target: "amy@example.com", Detail: "later detail", CreatedAt: at}),
		srv.store.RecordBreakGlassEvent(ctx, store.BreakGlassEvent{CodeID: id, Label: "Ward desk", Outcome: "later-scan", CreatedAt: at}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	for path, want := range map[string]string{
		"/admin/":                               "",
		"/admin/audit":                          "later-action",
		"/admin/access":                         "later-outcome",
		"/admin/people?email=amy%40example.com": "",
		"/admin/break":                          "Ward desk",
		"/admin/break/" + strconv.FormatInt(id, 10): "later-scan",
	} {
		r := c.get(path, nil)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), want) {
			t.Errorf("%s answered %d without %q", path, r.Code, want)
		}
	}
}
