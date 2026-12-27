package restoreguard

// A suspension survives a restore from a backup, and a restore of access is
// not replayed (design-docs/proposals/standing.md).

import (
	"context"
	"testing"
	"time"
)

// A suspension made after the backup is made again after the restore.
func TestStandingSuspensionIsReplayedAfterARestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	if _, err := e.g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	path := e.backup()

	if err := st.SuspendAccess(ctx, "amy@example.com", "admin@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}

	e.putBack(path)
	v, entries := e.start()
	if !v.Restored || !v.Known {
		t.Fatalf("the restore was not found, or the ledger does not reach back: %+v", v)
	}
	if len(entries) != 1 {
		t.Fatalf("%d entries to make again, want the suspension alone: %+v", len(entries), entries)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	if err := e.g.Settle(ctx, e.clock); err != nil {
		t.Fatal(err)
	}
	if on, err := e.st.Suspended(ctx, "amy@example.com"); err != nil || !on {
		t.Errorf("after the restore amy is in good standing (err %v)", err)
	}
}

// Restoring access is not a removal and is not replayed, and a guest
// deletion that is replayed does not lift a suspension the backup holds.
func TestStandingRestoreIsNotReplayedAndGuestDeletionKeepsIt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	for _, who := range []string{"amy@example.com", "stranger@elsewhere.org"} {
		if err := st.SuspendAccess(ctx, who, "admin@example.com", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	path := e.backup()

	if err := st.RestoreAccess(ctx, "amy@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteGuestAccount(ctx, "stranger@elsewhere.org", func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}

	e.putBack(path)
	_, entries := e.start()
	for _, en := range entries {
		for _, a := range en.Args {
			if a == "amy@example.com" {
				t.Errorf("restoring amy's access was recorded as a removal: %+v", en)
			}
		}
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	if err := e.g.Settle(ctx, e.clock); err != nil {
		t.Fatal(err)
	}
	// The backup holds amy suspended, and nothing after it lifts that.
	if on, _ := e.st.Suspended(ctx, "amy@example.com"); !on {
		t.Error("amy is in good standing after the restore, though the backup holds her suspended and a restore is never replayed")
	}
	if on, _ := e.st.Suspended(ctx, "stranger@elsewhere.org"); !on {
		t.Error("the replayed guest deletion lifted the guest's suspension")
	}
}
