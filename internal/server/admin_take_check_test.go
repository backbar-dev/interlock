package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/backbar-dev/interlock/internal/store"
)

func roleEventCount(t *testing.T, srv *Server) int {
	t.Helper()
	events, err := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == store.AdminActionRoleGive || e.Action == store.AdminActionRoleTake {
			n++
		}
	}
	return n
}

// A take that names no assignment now held is dropped: it records no audit
// event and sends no notice, whatever bytes its fields carry.
func TestTakeOfUnheldAssignmentIsDropped(t *testing.T) {
	standardOnly(t)
	srv, sender, c := appsAdmin(t)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignDomainGroup, Ref: "staff"})
	before := roleEventCount(t, srv)
	for name, v := range map[string]string{
		"unheld":  "take|admin|domain_group|other|0",
		"wrongrl": "take|user|domain_group|staff|0",
		"cr":      "take|admin|domain_group|staff\r|0",
		"long":    "take|admin|domain_group|" + strings.Repeat("x", 2000) + "|0",
		"longrl":  "take|" + strings.Repeat("r", 2000) + "|person|a@example.org|0",
	} {
		sender.reset()
		rec := c.postForm("/admin/apps/enquiries/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/enquiries")}, "c": {v}})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Nothing has been changed, so there is nothing to save.") {
			t.Errorf("%s: save = %d, want the nothing-to-save page", name, rec.Code)
		}
		if n := len(noticesAfter(sender, 0)); n != 0 {
			t.Errorf("%s: %d notices sent, want none", name, n)
		}
	}
	if n := roleEventCount(t, srv); n != before {
		t.Errorf("role events = %d, want %d", n, before)
	}
	as, _ := srv.store.ListRoleAssignments(context.Background(), "enquiries")
	if len(as) != 1 {
		t.Errorf("assignments = %+v, want the one held", as)
	}
}
