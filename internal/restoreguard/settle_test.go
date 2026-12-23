package restoreguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/store"
)

// respond answers a restore as the server does: the removals again, then the
// guard settled.
func (e *env) respond(entries []Entry) Replayed {
	e.t.Helper()
	ctx := context.Background()
	rep := e.g.Replay(ctx, entries)
	if err := e.g.Settle(ctx, e.clock); err != nil {
		e.t.Fatal(err)
	}
	return rep
}

func (e *env) inspect() Report {
	e.t.Helper()
	r, err := Inspect(e.dir, e.dbPath, e.openFn())
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) wantHolds(want bool, when string) {
	e.t.Helper()
	if r := e.inspect(); r.Holds != want {
		e.t.Errorf("%s: -check-revocations holds = %v, want %v\n%s", when, r.Holds, want, strings.Join(r.Lines, "\n"))
	}
}

// oldHost runs a gateway that is backed up, and that then removes n people
// from a list, one an hour, and with them a passkey, a card, an
// authenticator and a role. It returns the backup and the ledger.
func oldHost(t *testing.T, kr *secretbox.Keyring, n int) (backup string, ledger []byte) {
	t.Helper()
	ctx := context.Background()
	old := newEnv(t)
	old.kr = kr
	old.start()
	st := old.g.Wrap(old.st)
	h := seed(t, ctx, st)
	var people []string
	for i := range n {
		people = append(people, fmt.Sprintf("p%d@example.com", i))
	}
	if _, err := st.AddGroupMembers(ctx, "ward", people); err != nil {
		t.Fatal(err)
	}
	if err := old.st.SetTOTPSecret(ctx, "ada@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	backup = old.backup()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range people {
		old.clock = old.clock.Add(time.Hour)
		_, err := old.g.Tick(ctx)
		must(err)
		must(st.RemoveGroupMember(ctx, "ward", p))
	}
	_, err := st.DeletePasskey(ctx, "amy@example.com", h.passkeyID)
	must(err)
	must(st.RevokeBreakGlassCode(ctx, h.withdrawnID))
	must(st.DeleteTOTPSecret(ctx, "ada@example.com"))
	must(st.ApplyRoleChanges(ctx, nil, []store.RoleAssignment{{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "mo@example.com"}}, nil))
	ledger, err = os.ReadFile(ledgerPath(old.dir))
	must(err)
	old.st.Close()
	return backup, ledger
}

// rebuild puts backup and ledger on a new host, marked as the platform's
// restore marks it, and starts it an hour after the ledger's newest line.
func rebuild(t *testing.T, kr *secretbox.Keyring, backup string, ledger []byte) (*env, []Entry) {
	t.Helper()
	e := newEnv(t)
	e.kr = kr
	entries, _, err := func() ([]Entry, int, error) {
		copyLedger(t, ledger, e.dir)
		return ReadLedger(e.dir, kr.Open)
	}()
	if err != nil {
		t.Fatal(err)
	}
	e.clock = time.Unix(entries[len(entries)-1].At, 0).Add(time.Hour)
	e.putBack(backup)
	return e, e.markedStart()
}

func (e *env) markedStart() []Entry {
	e.t.Helper()
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := st.MarkRestored(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	v, entries := e.start()
	if !v.Restored {
		e.t.Fatal("the restore was not found")
	}
	return entries
}

// TestCheckHoldsAsSoonAsARestoreSettles: a restore answered correctly is
// accepted by -check-revocations at once, on a new host with the ledger put
// back, however many removals were made since the backup.
func TestCheckHoldsAsSoonAsARestoreSettles(t *testing.T) {
	for _, n := range []int{0, 1, 60} {
		t.Run(fmt.Sprintf("%d hours of removals", n), func(t *testing.T) {
			kr := testKeyring(t)
			backup, ledger := oldHost(t, kr, n)
			e, entries := rebuild(t, kr, backup, ledger)
			e.wantHolds(false, "before the response")
			if rep := e.respond(entries); rep.Failed != 0 || rep.Entries != n+4 {
				t.Fatalf("replay: %+v", rep)
			}
			e.wantHolds(true, "as soon as the restore settled")
		})
	}
}

// TestCheckHoldsAfterTwoRestoresInARow: the same old backup put back twice
// on a new host is found, answered and accepted both times, and so is a
// removal made between the two.
func TestCheckHoldsAfterTwoRestoresInARow(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 40)
	e, entries := rebuild(t, kr, backup, ledger)
	e.respond(entries)
	e.clock = e.clock.Add(time.Minute)
	if err := e.g.Wrap(e.st).RemoveGroupMember(ctx, "ward", "kim@example.com"); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(time.Minute)
	// Not marked: the guard alone finds it.
	e.putBack(backup)
	v, entries := e.start()
	if !v.Restored || v.Reason != ReasonBehind {
		t.Fatalf("the second restore was not found: %+v", v)
	}
	if rep := e.respond(entries); rep.Entries != 45 || rep.Failed != 0 {
		t.Fatalf("the second replay: %+v", rep)
	}
	e.wantHolds(true, "after the second restore")
	if m, _ := e.st.ListGroupMembers(ctx, "ward"); len(m) != 1 {
		t.Errorf("the list holds %v, want mo alone", m)
	}
}

// TestCheckHoldsAfterARestoreOnTheSameHost, whose guard is ahead of its
// ledger.
func TestCheckHoldsAfterARestoreOnTheSameHost(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	st := e.g.Wrap(e.st)
	seed(t, ctx, st)
	backup := e.backup()
	e.clock = e.clock.Add(time.Hour)
	if err := st.RemoveGroupMember(ctx, "ward", "mo@example.com"); err != nil {
		t.Fatal(err)
	}
	e.putBack(backup)
	v, entries := e.start()
	if !v.Restored {
		t.Fatal("the restore was not found")
	}
	e.respond(entries)
	e.wantHolds(true, "as soon as the restore settled")
}

// TestLaterBackupsAreStillFoundAfterSettling: moving the generation past the
// ledger never makes a later restore look like the live database, whether
// the backup is from the old host or the new one.
func TestLaterBackupsAreStillFoundAfterSettling(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 20)
	e, entries := rebuild(t, kr, backup, ledger)
	e.respond(entries)
	newer := e.backup() // in the very generation it settled at
	e.clock = e.clock.Add(time.Minute)
	if err := e.g.Wrap(e.st).RemoveGroupMember(ctx, "ward", "kim@example.com"); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{newer, backup} {
		e.putBack(b)
		v, entries := e.start()
		if !v.Restored {
			t.Fatal("a later restore was not found")
		}
		kim := false
		for _, x := range entries {
			kim = kim || (x.Kind == KindMember && x.Args[1] == "kim@example.com")
		}
		if !kim {
			t.Error("the removal made on the new host was not chosen to be made again")
		}
		e.respond(entries)
		e.wantHolds(true, "after the later restore")
	}
}

// TestRemovalWhileSettling: a command beside the gateway removes an
// authenticator after the gateway has read the ledger and before it settles.
// The removal holds and is in the ledger, the restored database keeps its
// backup's generation until the gateway settles, and the check passes at
// once.
func TestRemovalWhileSettling(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 20)
	e, entries := rebuild(t, kr, backup, ledger)
	if err := e.st.SetTOTPSecret(ctx, "bea@example.com", "sealed-bea"); err != nil {
		t.Fatal(err)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	before, _, _ := e.st.RestoreGuard(ctx)
	removeBeside(t, e, "bea@example.com")
	if after, _, _ := e.st.RestoreGuard(ctx); after != before {
		t.Fatalf("the command moved a restored database's guard from %+v to %+v", before, after)
	}
	if err := e.g.Settle(ctx, e.clock); err != nil {
		t.Fatal(err)
	}
	e.wantHolds(true, "as soon as the restore settled")
	if _, ok, _ := e.st.GetTOTPSecret(ctx, "bea@example.com"); ok {
		t.Error("the authenticator is back")
	}
	if es, _, _ := ReadLedger(e.dir, kr.Open); len(standing(es)) != 25 {
		t.Errorf("the ledger holds %d removals, want 25", len(standing(es)))
	}
}

// removeBeside removes an authenticator as a command beside the gateway
// does, with a guard of its own.
func removeBeside(t *testing.T, e *env, address string) {
	t.Helper()
	ctx := context.Background()
	cmd := Open(e.dir, e.st, e.now)
	if e.kr != nil {
		cmd.SetKeyring(e.kr.Seal, e.kr.Open)
	}
	if err := cmd.LoadRow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wrap(e.st).DeleteTOTPSecret(ctx, address); err != nil {
		t.Fatal(err)
	}
}

// TestCommandBeforeTheAnswerHidesNothing: a command run on a restored
// database before the gateway first starts on it leaves the restore to be
// found, marked or not, and every removal to be made again.
func TestCommandBeforeTheAnswerHidesNothing(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	e := newEnv(t)
	e.kr = kr
	copyLedger(t, ledger, e.dir)
	e.clock = e.clock.Add(24 * time.Hour)
	e.putBack(backup)
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	e.st = st
	removeBeside(t, e, "ada@example.com")
	v, entries := e.start()
	if !v.Restored || v.Reason != ReasonGuardEmpty {
		t.Fatalf("the command hid the restore: %+v", v)
	}
	if len(entries) != 8 {
		t.Fatalf("%d removals to make again, want the ledger's 7 and the command's", len(entries))
	}
	e.respond(entries)
	e.wantHolds(true, "after the answer")
}

// failing is a store whose removals of one kind fail while on is set.
type failing struct {
	*store.SQLite
	on *bool
}

func (f failing) RemoveGroupMember(ctx context.Context, group, email string) error {
	if *f.on && email == "p1@example.com" {
		return errors.New("cannot remove")
	}
	return f.SQLite.RemoveGroupMember(ctx, group, email)
}

// TestFailedRemovalStaysOwed: the check never passes while a removal that
// the replay could not make is owed, however far the generation moves and
// whatever restarts, and passes once a later try has made it. A restore of a
// backup taken meanwhile still owes it.
func TestFailedRemovalStaysOwed(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	e, entries := rebuild(t, kr, backup, ledger)
	on := true
	e.g.db = failing{e.st, &on}
	if rep := e.respond(entries); rep.Failed != 1 {
		t.Fatalf("replay: %+v", rep)
	}
	e.wantHolds(false, "after a removal failed")
	for range 40 {
		e.clock = e.clock.Add(time.Minute)
		if _, err := e.g.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if made, err := e.g.RetryOwed(ctx, payAtOnce); err != nil || len(made) != 0 {
		t.Fatalf("made %v, %v", made, err)
	}
	e.wantHolds(false, "after 40 minutes")
	owing := e.backup()
	e.stop()
	e.start()
	e.wantHolds(false, "after a restart")
	if made, err := e.g.RetryOwed(ctx, payAtOnce); err != nil || len(made) != 1 || made[0].Kind != KindMember {
		t.Fatalf("made %v, %v, want the one owed", made, err)
	}
	e.wantHolds(true, "once the removal was made")

	e.putBack(owing)
	v, entries := e.start()
	if !v.Restored {
		t.Fatal("the second restore was not found")
	}
	e.g.db = failing{e.st, &on}
	if rep := e.respond(entries); rep.Failed != 1 {
		t.Fatalf("the second replay: %+v, want the owed removal counted as failed", rep)
	}
	e.wantHolds(false, "after restoring a backup that owes a removal")
	on = false
	if made, _ := e.g.RetryOwed(ctx, payAtOnce); len(made) != 1 {
		t.Fatalf("made %v", made)
	}
	e.wantHolds(true, "once it was made")
}

// TestUnsavedDebtDoesNotSettle: when the removals that failed cannot be
// saved, the replay says so.
func TestUnsavedDebtDoesNotSettle(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 1)
	e, entries := rebuild(t, kr, backup, ledger)
	e.g.db = unsaving{e.st}
	if rep := e.g.Replay(context.Background(), entries); rep.Unsaved == nil {
		t.Error("the replay did not report that it could not save what is owed")
	}
	if e.g.madeTo != nil {
		t.Error("the generation would move past removals that may be owed")
	}
}

type unsaving struct{ *store.SQLite }

func (unsaving) SetOwedRemovals(context.Context, []string) error { return errors.New("full") }

// TestRemovalNotReadAtTheAnswerFailsTheCheck: removals the gateway could not
// read when it answered the restore were never made again, and the check
// says so once they can be read, however far the generation has moved.
func TestRemovalNotReadAtTheAnswerFailsTheCheck(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	lines := strings.SplitAfter(string(ledger), "\n")
	all, err := func() ([]Entry, error) {
		dir := t.TempDir()
		copyLedger(t, ledger, dir)
		es, _, err := ReadLedger(dir, kr.Open)
		return es, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	mid := slices.IndexFunc(all, func(e Entry) bool { return e.Kind == KindMember })
	for _, c := range []struct{ name, seen string }{
		{"the whole ledger", ""},
		{"its last four lines", strings.Join(lines[:len(lines)-5], "")},
		{"a line in the middle", strings.Join(lines[:mid], "") + "{not a line\n" + strings.Join(lines[mid+1:], "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := rebuild(t, kr, backup, ledger)
			copyLedger(t, []byte(c.seen), e.dir)
			entries := e.markedStart()
			e.respond(entries)
			copyLedger(t, ledger, e.dir)
			for range 40 {
				e.clock = e.clock.Add(time.Minute)
				if _, err := e.g.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			}
			row, _, _ := e.st.RestoreGuard(ctx)
			all, _, _ := ReadLedger(e.dir, kr.Open)
			if n := len(selectEntries(all, Verdict{Known: true, Lineage: row.Lineage, From: row.Gen})); n != 0 {
				t.Fatalf("the generation has not passed the ledger (%d left), so this proves nothing", n)
			}
			e.wantHolds(false, "with removals that were never made again")
		})
	}
}

// TestGapAloneIsLeftToFail: with a line missing, or one that cannot be read,
// the removals after it are made again and settled, so that the gap alone
// fails the check.
func TestGapAloneIsLeftToFail(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 5)
	lines := strings.SplitAfter(string(ledger), "\n")
	for name, seen := range map[string]string{
		"missing": strings.Join(lines[:3], "") + strings.Join(lines[4:], ""),
		"damaged": "{damaged\n" + string(ledger),
	} {
		e, entries := rebuild(t, kr, backup, []byte(seen))
		e.respond(entries)
		if r := e.inspect(); r.Holds || !r.GapOnly || len(r.Gaps) != 1 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// TestCheckLooksForEveryKind: with the generation past every entry, each kind
// of removal that does not hold fails the check, and the same thing given
// again later does not.
func TestCheckLooksForEveryKind(t *testing.T) {
	ctx := context.Background()
	const who, app = "mo@example.com", "clinic"
	role := store.RoleAssignment{App: app, Role: "user", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin}
	byList := store.RoleAssignment{App: app, Role: "user", Kind: store.AssignList, Ref: "ward"}
	add := func(e *env) error { _, err := e.st.AddGroupMembers(ctx, "ward", []string{who}); return err }
	give := func(a store.RoleAssignment) func(*env) error {
		return func(e *env) error { return e.st.ApplyRoleChanges(ctx, []store.RoleAssignment{a}, nil, nil) }
	}
	past, future := time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour)
	for _, c := range []struct {
		name  string
		have  func(*env) error
		entry Entry
	}{
		{"member", add, Entry{Kind: KindMember, Args: []string{"Ward", who}}},
		{"sync", add, Entry{Kind: KindSync, Args: []string{"ward", "x@example.com", who}}},
		{"guest's list", add, Entry{Kind: KindGuest, Args: []string{who, "other", "ward"}}},
		{"guest's passkey", func(e *env) error {
			_, err := e.st.CreatePasskey(ctx, store.Passkey{Email: who, CredentialID: []byte("c"), PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: time.Now()})
			return err
		}, Entry{Kind: KindGuest, Args: []string{who}}},
		{"group", func(*env) error { return nil }, Entry{Kind: KindGroup, Args: []string{"ward"}}},
		{"include", func(e *env) error { return e.st.AddGroupInclude(ctx, "ward", "other") }, Entry{Kind: KindInclude, Args: []string{"ward", "other"}}},
		{"domain", func(e *env) error { return e.st.AddGroupDomain(ctx, "dom", "example.net") }, Entry{Kind: KindDomain, Args: []string{"dom", "example.net"}}},
		{"reader", func(e *env) error {
			_, err := e.st.ApproveMemberReader(ctx, app, "ward", "a@example.com", time.Now())
			return err
		}, Entry{Kind: KindReader, Args: []string{app, "ward"}}},
		{"role", give(role), Entry{Kind: KindRole, Args: []string{app, "user", store.AssignPerson, "Mo@example.com"}}},
		{"a list's role", give(byList), Entry{Kind: KindRole, Args: []string{app, "user", store.AssignList, "Ward"}}},
		{"role until", give(role), Entry{Kind: KindRoleUntil, Args: []string{app, "user", store.AssignPerson, who, fmt.Sprint(future.Unix())}}},
		{"suspension", func(*env) error { return nil }, Entry{Kind: KindSuspend, Args: []string{who}}},
		{"authenticator", func(e *env) error { return e.st.SetTOTPSecret(ctx, who, "sealed") }, Entry{Kind: KindAuthenticator, Args: []string{who, sealedID("sealed")}}},
	} {
		for _, when := range []struct {
			name string
			at   time.Time
			want bool
		}{{"removed after it was given", future, false}, {"given again after it was removed", past, true}} {
			t.Run(c.name+", "+when.name, func(t *testing.T) {
				e := newEnv(t)
				e.start()
				for g, kind := range map[string]string{"ward": store.GroupKindList, "other": store.GroupKindList, "dom": store.GroupKindDomain} {
					if err := e.st.CreateGroupOfKind(ctx, g, g, kind); err != nil {
						t.Fatal(err)
					}
				}
				if err := c.have(e); err != nil {
					t.Fatal(err)
				}
				want := when.want
				switch c.entry.Kind {
				case KindSuspend:
					if want {
						if err := e.st.RecordAdminEvent(ctx, store.AdminEvent{Actor: "a@example.com", Action: store.AdminActionAccessRestore, Target: who, CreatedAt: time.Now()}); err != nil {
							t.Fatal(err)
						}
					}
				case KindAuthenticator:
					want = false // the very secret that was removed is never given again
				}
				row, _, _ := e.st.RestoreGuard(ctx)
				x := c.entry
				x.Lineage, x.Gen, x.At = row.Lineage, row.Gen-1, when.at.Unix()
				if _, err := e.g.appendLocked(context.Background(), x); err != nil {
					t.Fatal(err)
				}
				e.wantHolds(want, c.name)
				// Voided, it was never made, and is not looked for.
				x.Seq = 2
				e.g.voidLocked(context.Background(), []Entry{x})
				e.wantHolds(true, c.name+", voided")
			})
		}
	}
}

// TestSameSecondIsNotTakenForGivenAgain: a role given in the very second of
// its removal may be the one the removal never reached, so it fails the
// check.
func TestSameSecondIsNotTakenForGivenAgain(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	at := e.clock
	if err := e.st.ApplyRoleChanges(ctx, []store.RoleAssignment{{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "mo@example.com", How: store.AssignedByAdmin, CreatedAt: at}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	row, _, _ := e.st.RestoreGuard(ctx)
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{at.Add(-time.Second), true}, {at, false}} {
		if _, err := e.g.appendLocked(context.Background(), Entry{Lineage: row.Lineage, Gen: row.Gen - 1, At: c.at.Unix(), Kind: KindRole, Args: []string{"clinic", "user", store.AssignPerson, "mo@example.com"}}); err != nil {
			t.Fatal(err)
		}
		e.wantHolds(c.want, fmt.Sprintf("removed %s after it was given", c.at.Sub(at)))
	}
}

// TestOwedAloneFailsTheCheck: a removal of a kind the check cannot look for,
// such as one an earlier build registered, fails the check while it is owed,
// though the generation has passed it.
func TestOwedAloneFailsTheCheck(t *testing.T) {
	e := newEnv(t)
	e.start()
	row, _, _ := e.st.RestoreGuard(context.Background())
	odd := Entry{Lineage: row.Lineage, Gen: row.Gen - 1, At: e.clock.Unix(), Kind: "not-a-kind", Args: []string{"x"}}
	if _, err := e.g.appendLocked(context.Background(), odd); err != nil {
		t.Fatal(err)
	}
	e.wantHolds(true, "before a restore asks for it")
	if rep := e.g.Replay(context.Background(), []Entry{odd}); rep.Failed != 1 || rep.Unsaved != nil {
		t.Fatalf("replay: %+v", rep)
	}
	e.wantHolds(false, "while it is owed")
}

// TestNothingRecordedIsNotSaidToHold: with no removal recorded, or only one
// that failed and was voided, the check passes and says that there was
// nothing to check. With one recorded, it says that every one holds.
func TestNothingRecordedIsNotSaidToHold(t *testing.T) {
	ctx := context.Background()
	e, on := newEnv(t), true
	last := func(want, when string) {
		t.Helper()
		r := e.inspect()
		if got := r.Lines[len(r.Lines)-1]; !r.Holds || got != want {
			t.Errorf("%s: holds = %v, %q, want %q\n%s", when, r.Holds, got, want, strings.Join(r.Lines, "\n"))
		}
	}
	e.start()
	last(MsgCheckNothing, "a new gateway")
	if err := e.st.CreateGroup(ctx, "ward", "Ward"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AddGroupMembers(ctx, "ward", []string{"p1@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Wrap(failing{e.st, &on}).RemoveGroupMember(ctx, "ward", "p1@example.com"); err == nil {
		t.Fatal("the removal did not fail")
	}
	last(MsgCheckNothing, "a removal that failed and was voided")
	if err := e.g.Wrap(e.st).RemoveGroupMember(ctx, "ward", "p1@example.com"); err != nil {
		t.Fatal(err)
	}
	last(MsgCheckHolds, "a recorded removal")
}
