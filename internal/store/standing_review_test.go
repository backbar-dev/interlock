package store

// Independent review of standing (design-docs/proposals/standing.md, with
// design-docs/proposals/standing-review.md). Each test asserts a rule from
// the design, not from an implementation, which does not exist yet.
//
// The builder provides, on the Store interface and on *SQLite:
//
//	SuspendAccess(ctx context.Context, email, by string, at time.Time) error
//	RestoreAccess(ctx context.Context, email string) error
//	Suspended(ctx context.Context, email string) (bool, error)
//	ListSuspended(ctx context.Context) ([]Suspension, error)
//
//	type Suspension struct {
//		Email, By string
//		At        time.Time
//	}
//
// The address passed in is the one the caller has normalised (lower case,
// trimmed, and with any +tag removed, review finding 2). The store compares
// without regard to case all the same, as role_assignments does.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

var stNow = time.Unix(1_800_000_000, 0)

func stSuspended(t *testing.T, s *SQLite, email string) bool {
	t.Helper()
	got, err := s.Suspended(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The rule and "What holds" 1 and 7: any address can be suspended, whether
// or not the store holds anything for it, and the one row is the whole of
// the state: suspending again leaves one row, and restoring removes it.
func TestStandingSuspendRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if stSuspended(t, s, "never.seen@elsewhere.org") {
		t.Fatal("an unknown address reads as suspended")
	}
	if err := s.SuspendAccess(ctx, "never.seen@elsewhere.org", "admin@example.com", stNow); err != nil {
		t.Fatalf("an address the store has never seen could not be suspended: %v", err)
	}
	if !stSuspended(t, s, "never.seen@elsewhere.org") {
		t.Fatal("the suspension did not hold")
	}
	if stSuspended(t, s, "other@elsewhere.org") {
		t.Fatal("another address reads as suspended")
	}
	if err := s.SuspendAccess(ctx, "never.seen@elsewhere.org", "boss@example.com", stNow.Add(time.Hour)); err != nil {
		t.Fatalf("suspending a suspended address: %v", err)
	}
	list, err := s.ListSuspended(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Email != "never.seen@elsewhere.org" || list[0].By == "" || list[0].At.IsZero() {
		t.Fatalf("ListSuspended = %+v, want one row for the address with who and when", list)
	}
	if err := s.RestoreAccess(ctx, "never.seen@elsewhere.org"); err != nil {
		t.Fatal(err)
	}
	if stSuspended(t, s, "never.seen@elsewhere.org") {
		t.Fatal("restoring did not lift the suspension")
	}
	if list, _ := s.ListSuspended(ctx); len(list) != 0 {
		t.Fatalf("ListSuspended after restoring = %+v", list)
	}
	// Restoring an address in good standing changes nothing and is no error.
	if err := s.RestoreAccess(ctx, "never.seen@elsewhere.org"); err != nil {
		t.Errorf("restoring an address in good standing: %v", err)
	}
}

// ListSuspended reports who suspended the address and when, as the People
// list and the person's page show them.
func TestStandingListRecordsWhoAndWhen(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.SuspendAccess(ctx, "amy@example.com", "admin@example.com", stNow); err != nil {
		t.Fatal(err)
	}
	if err := s.SuspendAccess(ctx, "bob@example.com", "boss@example.com", stNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSuspended(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Suspension{}
	for _, x := range list {
		got[x.Email] = x
	}
	if a := got["amy@example.com"]; a.By != "admin@example.com" || !a.At.Equal(stNow) {
		t.Errorf("amy: %+v", a)
	}
	if b := got["bob@example.com"]; b.By != "boss@example.com" || !b.At.Equal(stNow.Add(time.Minute)) {
		t.Errorf("bob: %+v", b)
	}
}

// Review finding 2: the store compares without regard to case, so an
// address written in another case is the same address.
func TestStandingIgnoresCase(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.SuspendAccess(ctx, "amy@example.com", "admin@example.com", stNow); err != nil {
		t.Fatal(err)
	}
	if !stSuspended(t, s, "AMY@Example.com") {
		t.Error("the address in capitals reads as in good standing")
	}
	if err := s.RestoreAccess(ctx, "Amy@Example.COM"); err != nil {
		t.Fatal(err)
	}
	if stSuspended(t, s, "amy@example.com") {
		t.Error("restoring in another case left the suspension")
	}
}

// The rule: suspension keeps everything the person holds. Suspending and
// restoring leave the roles, the list memberships, the passkeys, an
// invitation and a passkey setup code exactly as they were.
func TestStandingKeepsEverythingHeld(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const amy = "amy@example.com"
	if err := s.CreateGroupOfKind(ctx, "ward", "Ward", GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMembers(ctx, "ward", []string{amy}); err != nil {
		t.Fatal(err)
	}
	until := stNow.Add(30 * 24 * time.Hour)
	if err := s.ApplyRoleChanges(ctx, []RoleAssignment{{App: "clinic", Role: "admin", Kind: AssignPerson, Ref: amy, Until: until, How: AssignedByAdmin, CreatedAt: stNow}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePasskey(ctx, Passkey{Email: amy, CredentialID: []byte("c1"), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"), Label: "x", CreatedAt: stNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateInvitations(ctx, []Invitation{{Email: amy, App: "clinic", Role: "user", TokenHash: "t", CreatedBy: "admin@example.com", CreatedAt: stNow, SentAt: stNow, ExpiresAt: stNow.Add(7 * 24 * time.Hour)}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePasskeySetupCode(ctx, PasskeySetupCode{Email: amy, CodeHash: "h", CreatedBy: "admin@example.com", CreatedAt: stNow, ExpiresAt: stNow.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		groups, err := s.GroupMembershipsOf(ctx, amy)
		if err != nil {
			t.Fatal(err)
		}
		as, err := s.ListRoleAssignments(ctx, "clinic")
		if err != nil {
			t.Fatal(err)
		}
		pks, err := s.ListPasskeys(ctx, amy)
		if err != nil {
			t.Fatal(err)
		}
		invs, err := s.ListInvitations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, v := range invs {
			if v.Email == amy && v.Open(stNow) {
				open++
			}
		}
		_, code, err := s.GetPasskeySetupCode(ctx, amy)
		if err != nil {
			t.Fatal(err)
		}
		var until string
		for _, a := range as {
			if a.Ref == amy {
				until = a.Until.UTC().Format(time.RFC3339)
			}
		}
		return fmt.Sprintf("%s|%s|%d|%d|%d|%v", strings.Join(groups, ","), until, len(as), len(pks), open, code)
	}
	before := snapshot()
	if before != "ward|"+until.UTC().Format(time.RFC3339)+"|1|1|1|true" {
		t.Fatalf("the seed is not what the test expects: %s", before)
	}
	if err := s.SuspendAccess(ctx, amy, "admin@example.com", stNow); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(); got != before {
		t.Errorf("suspending changed what amy holds: %s, was %s", got, before)
	}
	if err := s.RestoreAccess(ctx, amy); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(); got != before {
		t.Errorf("restoring did not return exactly what amy held: %s, was %s", got, before)
	}
}

// "What holds" 11: deleting a guest's details does not lift a suspension.
func TestStandingSurvivesGuestDeletion(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const guest = "stranger@elsewhere.org"
	if err := s.SuspendAccess(ctx, guest, "admin@example.com", stNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteGuestAccount(ctx, guest, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if !stSuspended(t, s, guest) {
		t.Error("deleting the guest's details lifted the suspension")
	}
}

// "What holds" 1: the suspension has no end date. A sweep of expired rows
// of every kind leaves it.
func TestStandingIsNotSweptAway(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.SuspendAccess(ctx, "amy@example.com", "admin@example.com", stNow); err != nil {
		t.Fatal(err)
	}
	far := stNow.Add(10 * 365 * 24 * time.Hour)
	if err := s.DeleteExpiredCodes(ctx, far); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExpiredSessions(ctx, far); err != nil {
		t.Fatal(err)
	}
	if !stSuspended(t, s, "amy@example.com") {
		t.Error("a sweep of expired rows lifted the suspension")
	}
}
