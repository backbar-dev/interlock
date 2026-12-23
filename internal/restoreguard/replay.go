package restoreguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/logsafe"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// Replayed counts what Replay made again.
type Replayed struct {
	Entries        int // entries given
	UpTo           int // of them, those a partial record reaches to (UpTo); set by the caller
	Failed         int // entries that could not be made again
	CardsLost      int // cards withdrawn because their replacement was lost
	Authenticators int // authenticators removed again
	Suspensions    int // suspensions made again
	// Unsaved is set when the owed removals (Replay) could not be saved, so
	// that the restore must not be settled.
	Unsaved error
}

// Replay makes each entry's removal again, in order, on the database
// itself (not through Wrap, so nothing is recorded twice). Each removal is
// idempotent: one already made, or of something the restored database does
// not hold, changes nothing. A removal that fails is logged and counted, and
// the rest carry on.
//
// The removals that failed are owed: the database keeps them, RetryOwed
// tries them again, and -check-revocations fails while there is one. A
// restored database may hold some owed from an earlier restore, which are
// tried here too.
func (g *Guard) Replay(ctx context.Context, entries []Entry) Replayed {
	registryFrozen.Store(true)
	out := Replayed{Entries: len(entries)}
	before, err := g.db.OwedRemovals(ctx)
	if err != nil {
		out.Unsaved = err
		return out
	}
	given := map[string]bool{}
	for _, e := range entries {
		given[owedLine(e)] = true
	}
	var owed []string
	for _, line := range before {
		if given[line] {
			continue
		}
		if e, _, err := g.pay(ctx, line, payAtOnce); err != nil {
			logReplayFailed(e, err)
			owed = append(owed, line)
			out.Failed++
		}
	}
	madeTo := map[string]int64{}
	for _, e := range entries {
		if err := g.replayOne(ctx, e, &out); err != nil {
			out.Failed++
			owed = append(owed, owedLine(e))
			logReplayFailed(e, err)
		}
		madeTo[e.Lineage] = max(madeTo[e.Lineage], e.Gen)
	}
	if out.Unsaved = g.db.SetOwedRemovals(ctx, owed); out.Unsaved != nil {
		return out
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.whole {
		g.madeTo = madeTo
	}
	return out
}

func logReplayFailed(e Entry, err error) {
	args := make([]string, len(e.Args))
	for i, a := range e.Args {
		args[i] = logsafe.Value(a)
	}
	slog.Error(LogReplayFailed, "kind", logsafe.Value(e.Kind), "args", args, "err", logsafe.Err(err))
}

// owedLine is e as the database keeps it while it is owed.
func owedLine(e Entry) string {
	b, _ := json.Marshal(e) // strings and numbers alone: it cannot fail
	return string(b)
}

// Owed is an owed removal about to be made, with the row IDs of the passkeys
// and cards it takes away, whose sessions end with it.
type Owed struct {
	Entry
	Passkeys, Cards []int64
}

// Pay makes one owed removal: it calls remove, after whatever has to happen
// first.
type Pay func(o Owed, remove func() error) error

// pay makes an owed removal through do. It reports whether anything was left
// to remove, and an error leaves the removal owed. A line that cannot be read
// stays owed, since nothing says what it asked for.
func (g *Guard) pay(ctx context.Context, line string, do Pay) (Entry, bool, error) {
	var e Entry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		return e, false, err
	}
	left, err := g.leftOf(ctx, e)
	if err != nil || len(left) == 0 {
		return e, false, err
	}
	o := Owed{Entry: e}
	for _, x := range left {
		if len(x.Args) != 1 {
			continue
		}
		switch x.Kind {
		case KindPasskey:
			id, err := base64.RawURLEncoding.DecodeString(x.Args[0])
			if err != nil {
				return e, false, err
			}
			p, ok, err := g.db.PasskeyByCredentialID(ctx, id)
			if err != nil {
				return e, false, err
			}
			if ok {
				o.Passkeys = append(o.Passkeys, p.ID)
			}
		case KindCard, KindCardReplaced:
			c, ok, err := g.db.LookupBreakGlassByTokenHash(ctx, x.Args[0])
			if err != nil {
				return e, false, err
			}
			if ok {
				o.Cards = append(o.Cards, c.ID)
			}
		}
	}
	return e, true, do(o, func() error {
		for _, x := range left {
			if err := g.replayOne(ctx, x, &Replayed{}); err != nil {
				return err
			}
		}
		return nil
	})
}

// leftOf is what an owed removal still has to take away. An owed removal may
// be made long after it was recorded, so what was given again since is left
// alone, by the test that -check-revocations uses (removedGrants). A removal
// that test does not cover names one thing for ever, such as a passkey, and
// is made as it stands.
func (g *Guard) leftOf(ctx context.Context, e Entry) ([]Entry, error) {
	if e.Kind == KindAuthenticator {
		return []Entry{e}, nil
	}
	grants := removedGrants(e, nil)
	if len(grants) == 0 {
		return []Entry{e}, nil
	}
	var out []Entry
	for _, r := range grants {
		held, err := g.db.HoldsRemoved(ctx, r)
		if err != nil {
			return nil, err
		}
		if !held {
			continue
		}
		part := e
		switch r.Kind {
		case store.RemovedMember:
			part.Kind, part.Args = KindMember, r.Args
		case store.RemovedPasskeysOf:
			ps, err := g.db.ListPasskeys(ctx, r.Args[0])
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				if p.CreatedAt.Unix() <= e.At {
					part.Kind, part.Args = KindPasskey, []string{base64.RawURLEncoding.EncodeToString(p.CredentialID)}
					out = append(out, part)
				}
			}
			continue
		}
		out = append(out, part)
	}
	return out, nil
}

// RetryOwed makes the removals a replay could not make, each through do, and
// returns those it made: at each start and each minute, until none is owed. A
// removal an administrator has made by hand, and one whose access has been
// given again, is paid by finding nothing to remove.
func (g *Guard) RetryOwed(ctx context.Context, do Pay) ([]Entry, error) {
	owed, err := g.db.OwedRemovals(ctx)
	if err != nil || len(owed) == 0 {
		return nil, err
	}
	var made []Entry
	var left []string
	for _, line := range owed {
		e, any, err := g.pay(ctx, line, do)
		switch {
		case err != nil:
			logReplayFailed(e, err)
			left = append(left, line)
		case any:
			made = append(made, e)
		default:
			slog.Info(LogOwedGone, "kind", logsafe.Value(e.Kind))
		}
	}
	if len(left) == len(owed) {
		return nil, nil
	}
	return made, g.db.SetOwedRemovals(ctx, left)
}

// payAtOnce is the Pay of an answer to a restore, which ends every session.
func payAtOnce(_ Owed, remove func() error) error { return remove() }

// extraKind is a removal a build adds to the ledger (RegisterReplay).
type extraKind struct {
	args int
	fn   func(ctx context.Context, db DB, args []string) error
}

// extraKinds are the removals RegisterReplay added. It is written only
// before the first guard is opened (registryFrozen), so it is read without
// a lock.
var extraKinds = map[string]extraKind{}

// registryFrozen is set by Open and Replay: from then on RegisterReplay
// panics, so the kinds a replay knows are fixed before any ledger is read.
var registryFrozen atomic.Bool

// RegisterReplay adds a kind of removal that Replay makes again with fn,
// given entries of exactly args arguments. A demonstration build registers
// its visit revocation this way, from an init function, so the standard
// build knows no such kind. Registering a kind twice, or one of the
// built-in kinds, or registering one after a guard has been opened or a
// replay made, panics. An entry of a kind nobody registered fails at
// replay, logged and counted, never skipped.
func RegisterReplay(kind string, args int, fn func(ctx context.Context, db DB, args []string) error) {
	if registryFrozen.Load() {
		panic("restoreguard: " + kind + " is registered after a guard was opened")
	}
	switch kind {
	case KindPasskey, KindCard, KindCardReplaced, KindAuthenticator, KindMember, KindSync, KindGroup,
		KindInclude, KindDomain, KindRole, KindRoleUntil, KindReader, KindGuest, KindSuspend, KindCheckpoint, KindVoid, "":
		panic("restoreguard: " + kind + " is a built-in kind")
	}
	if removedKinds[kind] {
		panic("restoreguard: " + kind + " is a removed kind")
	}
	if _, dup := extraKinds[kind]; dup {
		panic("restoreguard: " + kind + " is registered twice")
	}
	extraKinds[kind] = extraKind{args, fn}
}

// removedKinds are the kinds of the teams, which have been removed from
// Backbar, under their names before and after the workspace was renamed // retired-term-ok
// the team. A ledger written by an earlier release may still hold them, in
// lines that are never rewritten. The database holds no team to remove
// again, so replayOne makes nothing of them, and they count neither as made
// nor as failed. No build may register one again.
var removedKinds = map[string]bool{
	"team-created": true, "team": true, "team-member": true, "team-role": true,
	"workspace-created": true, "workspace": true, "workspace-member": true, "workspace-role": true, // retired-term-ok
}

// endSessionsOf deletes the sessions of an address, in any tagged form, from
// the database. A restore signs everyone out all the same; this keeps the
// replay of a suspension true by itself.
func (g *Guard) endSessionsOf(ctx context.Context, key string) error {
	rows, err := g.db.ListSessions(ctx, time.Unix(0, 0))
	if err != nil {
		return err
	}
	var ids []int64
	for _, x := range rows {
		if x.Kind != session.KindBreakGlass && authz.BaseAddress(x.Email) == key {
			ids = append(ids, x.ID)
		}
	}
	return g.db.DeleteSessions(ctx, ids)
}

func (g *Guard) replayOne(ctx context.Context, e Entry, out *Replayed) error {
	db := g.db
	if removedKinds[e.Kind] {
		return nil
	}
	if x, ok := extraKinds[e.Kind]; ok {
		if len(e.Args) != x.args {
			return fmt.Errorf("an entry of kind %q with %d arguments", e.Kind, len(e.Args))
		}
		return x.fn(ctx, db, e.Args)
	}
	want := map[string]int{
		KindPasskey: 1, KindCard: 1, KindCardReplaced: 1, KindAuthenticator: 2, KindMember: 2,
		KindGroup: 1, KindInclude: 2, KindDomain: 2, KindRole: 4, KindRoleUntil: 5, KindReader: 2,
		KindSuspend: 1,
	}
	n, known := want[e.Kind]
	var bad bool
	switch {
	case e.Kind == KindSync:
		bad = len(e.Args) < 2
	case e.Kind == KindGuest:
		bad = len(e.Args) < 1
	case !known:
		bad = true
	default:
		bad = len(e.Args) != n
	}
	if bad {
		return fmt.Errorf("an entry of kind %q with %d arguments", e.Kind, len(e.Args))
	}
	a := e.Args
	switch e.Kind {
	case KindPasskey:
		id, err := base64.RawURLEncoding.DecodeString(a[0])
		if err != nil {
			return err
		}
		p, ok, err := db.PasskeyByCredentialID(ctx, id)
		if err != nil || !ok {
			return err
		}
		_, err = db.DeletePasskey(ctx, p.Email, p.ID)
		return err
	case KindCard, KindCardReplaced:
		c, ok, err := db.LookupBreakGlassByTokenHash(ctx, a[0])
		if err != nil || !ok || c.Status != store.BreakGlassActive {
			return err
		}
		if err := db.RevokeBreakGlassCode(ctx, c.ID); err != nil {
			return err
		}
		if e.Kind == KindCardReplaced {
			out.CardsLost++
		}
		return nil
	case KindAuthenticator:
		// Only the secret that was replaced or removed: a newer one, set up
		// before the backup was taken, stays.
		cur, ok, err := db.GetTOTPSecret(ctx, a[0])
		if err != nil || !ok || g.idOf(cur) != a[1] {
			return err
		}
		if err := db.DeleteTOTPSecret(ctx, a[0]); err != nil {
			return err
		}
		out.Authenticators++
		return nil
	case KindMember:
		return db.RemoveGroupMember(ctx, a[0], a[1])
	case KindSync:
		for _, addr := range a[1:] {
			if err := db.RemoveGroupMember(ctx, a[0], addr); err != nil {
				return err
			}
		}
		return nil
	case KindGroup:
		err := db.DeleteGroup(ctx, a[0])
		if errors.Is(err, store.ErrGroupHoldsRoles) {
			// A role given to the group before the backup and taken after
			// it is recorded (and made again) before the deletion; one
			// still held was given after the deletion's entry, so the
			// group stays.
			return nil
		}
		return err
	case KindInclude:
		return db.RemoveGroupInclude(ctx, a[0], a[1])
	case KindDomain:
		return db.RemoveGroupDomain(ctx, a[0], a[1])
	case KindRole:
		return db.ApplyRoleChanges(ctx, nil, []store.RoleAssignment{{App: a[0], Role: a[1], Kind: a[2], Ref: a[3]}}, nil)
	case KindRoleUntil:
		// Only ever an earlier end: an assignment that ends sooner already,
		// or is not there, is left alone.
		n, err := strconv.ParseInt(a[4], 10, 64)
		if err != nil {
			return err
		}
		until := time.Unix(n, 0)
		cur, err := db.ListRoleAssignments(ctx, a[0])
		if err != nil {
			return err
		}
		for _, c := range cur {
			if keyOf(c) != (roleKey{a[0], a[1], a[2], a[3]}) || !narrows(c.Until, until) {
				continue
			}
			next := c
			next.Until = until
			return db.ApplyRoleChanges(ctx, []store.RoleAssignment{next}, []store.RoleAssignment{c}, nil)
		}
		return nil
	case KindReader:
		_, err := db.WithdrawMemberReader(ctx, a[0], a[1])
		return err
	case KindGuest:
		// The lists the deletion took the guest off, and no other: a feed's
		// list, which the deletion kept, stays.
		lists := a[1:]
		_, err := db.DeleteGuestAccount(ctx, a[0], func(g string) bool { return !slices.Contains(lists, g) })
		return err
	case KindSuspend:
		// The row is written again, and the address's sessions end. An
		// address already suspended in the restored database counts too:
		// the entry was recorded, and the row holds.
		if err := db.SuspendAccess(ctx, a[0], ActorRestoreDetected, time.Unix(e.At, 0)); err != nil {
			return err
		}
		if err := g.endSessionsOf(ctx, a[0]); err != nil {
			return err
		}
		out.Suspensions++
		return nil
	}
	return nil
}
