package restoreguard

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Teams have been removed from Backbar. A ledger written by an earlier
// release may still hold the team kinds, under either name, in lines that
// are never rewritten. Replaying them makes nothing and fails nothing,
// whatever their arguments, and the entries around them are made as before;
// no build may register one of them again.
func TestRemovedTeamKindsReplayAsNothing(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	at := time.Now().Unix()
	var entries []Entry
	for kind := range removedKinds {
		entries = append(entries, Entry{Kind: kind, Args: []string{"ledger", "north"}, At: at}, Entry{Kind: kind, At: at})
	}
	entries = append(entries, Entry{Kind: "no-such-kind", Args: []string{"x"}, At: at})
	if rep := e.g.Replay(ctx, entries); rep.Failed != 1 {
		t.Errorf("replay: %+v, want only the unknown kind to fail", rep)
	}
	was := registryFrozen.Load()
	t.Cleanup(func() { registryFrozen.Store(was) })
	for kind := range removedKinds {
		registryFrozen.Store(false)
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "is a removed kind") {
					t.Errorf("registering the removed kind %q: %v, want a panic naming it removed", kind, r)
				}
			}()
			RegisterReplay(kind, 1, func(context.Context, DB, []string) error { return nil })
		}()
		if _, ok := extraKinds[kind]; ok {
			delete(extraKinds, kind)
			t.Errorf("the removed kind %q was registered", kind)
		}
	}
}
