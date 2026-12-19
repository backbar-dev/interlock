package restoreguard

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

// A replayed suspension writes the row and ends the address's sessions, in
// every tagged form, and no one else's. An entry with the wrong number of
// arguments fails and is counted, never skipped.
func TestStandingReplayEndsTheAddressesSessions(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	now := time.Now().Truncate(time.Second)
	mk := func(addr, kind string, h byte) {
		t.Helper()
		if _, err := e.st.CreateSession(ctx, store.Session{Hash: []byte{h}, Email: addr, Kind: kind, SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	mk("amy@example.com", "", 1)
	mk("amy+work@example.com", "", 2)
	mk("bob@example.com", "", 3)
	rep := e.g.Replay(ctx, []Entry{{Kind: KindSuspend, Args: []string{"amy@example.com"}, At: now.Unix()}})
	if rep.Failed != 0 || rep.Suspensions != 1 {
		t.Fatalf("replay: %+v", rep)
	}
	if on, err := e.st.Suspended(ctx, "amy@example.com"); err != nil || !on {
		t.Errorf("the replayed suspension did not write the row (%v)", err)
	}
	left, err := e.st.ListSessions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].Email != "bob@example.com" {
		t.Errorf("sessions left after the replay: %+v, want bob's alone", left)
	}
	bad := e.g.Replay(ctx, []Entry{{Kind: KindSuspend, Args: []string{"amy@example.com", "extra"}}, {Kind: KindSuspend}})
	if bad.Failed != 2 {
		t.Errorf("entries with the wrong arguments: %+v, want both counted as failed", bad)
	}
}

// The wrapped store records the address in its stored form, so that a
// replay compares like with like.
func TestStandingWrappedSuspensionIsRecordedLowerCase(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	if _, err := e.g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	path := e.backup()
	if err := st.SuspendAccess(ctx, "Amy@Example.com", "admin@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	if len(entries) != 1 || entries[0].Kind != KindSuspend || len(entries[0].Args) != 1 || entries[0].Args[0] != "amy@example.com" {
		t.Fatalf("entries = %+v, want one suspension of amy@example.com", entries)
	}
}

// failingDelete is a store whose session deletion fails.
type failingDelete struct{ DB }

func (failingDelete) DeleteSessions(context.Context, []int64, ...store.EndedSession) error {
	return errors.New("cannot delete")
}

// A suspension whose sessions could not be ended is counted as failed, and
// not as made again, though the row was written.
func TestStandingReplayCountsOnlyWhatEndedItsSessions(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	g := Open(e.dir, failingDelete{e.st}, e.now)
	rep := g.Replay(ctx, []Entry{{Kind: KindSuspend, Args: []string{"amy@example.com"}, At: time.Now().Unix()}})
	if rep.Failed != 1 || rep.Suspensions != 0 {
		t.Errorf("replay = %+v, want one failure and no suspension made again", rep)
	}
}
