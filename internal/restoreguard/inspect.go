package restoreguard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/store"
)

// Report is what Inspect found: counts and times only, never an address, a
// credential or a token, so that a restore drill can read it.
type Report struct {
	Lines []string
	Holds bool
	// Pending is set when the next start would take the database as restored.
	Pending bool
	// Gaps names the gaps in the record that nobody has accepted, and GapOnly
	// is set when they alone keep Holds from being set.
	Gaps    []string
	GapOnly bool
	gaps    []gap // the same
}

// Inspect is -check-revocations: it reads the guard directory and the
// database at dbPath, read-only, and reports whether the next start would
// take the database as restored, the ledger's state, and whether the
// removals it records hold in the database. It takes no lock and writes
// nothing. Run after the gateway has started on a restored database, it
// should report that every recorded removal holds.
//
// open is the gateway's at-rest keyring's Open, for the ledger's sealed
// lines.
func Inspect(dir, dbPath string, open func(string) (string, error)) (Report, error) {
	var r Report
	add := func(format string, args ...any) { r.Lines = append(r.Lines, fmt.Sprintf(format, args...)) }
	usable := dir != ""
	var st *State
	var entries, raw []Entry
	var damaged []gap
	written := map[string]int64{}
	var linesErr error
	if dir == "" {
		add(MsgCheckNoDir)
	} else {
		err := CheckDir(dir)
		if err == nil {
			if st, err = readState(dir); err == nil {
				if st != nil {
					// Before the ledger, which may be written meanwhile.
					written[st.Lineage], linesErr = readLines(dir, st)
				}
				raw, entries, damaged, err = readRecord(dir, open)
			}
		}
		if err != nil {
			add(MsgCheckBadDir, err)
			usable = false
		} else {
			add(MsgCheckDir, dir)
			if linesErr != nil {
				add(MsgCheckNoLines)
			}
		}
	}
	var creds [][]byte
	var cards []string
	var others []store.RemovedGrant
	recorded := standing(entries)
	for _, e := range recorded {
		others = append(others, removedGrants(e, open)...)
		switch {
		case e.Kind == KindPasskey && len(e.Args) == 1:
			if id, err := base64.RawURLEncoding.DecodeString(e.Args[0]); err == nil {
				creds = append(creds, id)
			}
		case (e.Kind == KindCard || e.Kind == KindCardReplaced) && len(e.Args) == 1:
			cards = append(cards, e.Args[0])
		}
	}
	chk, err := store.CheckRevocations(dbPath, creds, cards, others)
	if errors.Is(err, fs.ErrNotExist) {
		add(MsgCheckNoDB, dbPath)
		return r, nil
	}
	if err != nil {
		return r, err
	}
	var row *store.RestoreGuardRow
	if chk.HasRow {
		row = &chk.Row
	}
	v := judge(row, st, usable, false)
	r.Pending = v.Restored
	if v.Restored {
		add(MsgCheckPending, v.Reason)
	} else {
		add(MsgCheckClean)
	}
	if row != nil && !row.RestoredAt.IsZero() {
		add(MsgCheckLast, stamp(row.RestoredAt))
	} else {
		add(MsgCheckNever)
	}
	unapplied := 0
	gaps := damaged
	s := spanOf(entries, raw, v.Lineage, written[v.Lineage])
	if len(entries) == 0 {
		add(MsgCheckEmpty)
	} else {
		// The count is of removals; the time is of the newest line,
		// checkpoints included.
		add(MsgCheckLedger, len(recorded), stamp(time.Unix(entries[len(entries)-1].At, 0)))
		// What a start would make again now, whether or not it would take
		// the database as restored.
		unapplied = len(selectEntries(entries, v))
		add(MsgCheckUnapplied, unapplied)
		if v.Known && s.found {
			add(MsgCheckReaches, stamp(time.Unix(s.last.At, 0)))
			if s.gap {
				add(MsgCheckGap)
				gaps = append(gaps, s.missing...)
			}
			if s.lacksStart(v.From) || s.lostStart(time.Now()) {
				add(MsgCheckGapStart)
				gaps = append(gaps, missingLines(v.Lineage, 1, s.first.Seq-1, 0, s.first.At))
			}
		}
	}
	if v.Known && !s.found && s.gap {
		add(MsgCheckGapStart)
		gaps = append(gaps, s.missing...)
	}
	// A restore starts a new lineage on a new server, and the removals of the
	// earlier ones are recorded under theirs.
	earlier := false
	for _, l := range lineagesOf(raw) {
		if l == v.Lineage {
			continue
		}
		s := spanOf(entries, raw, l, 0)
		if s.lostStart(time.Now()) {
			s.missing = append(s.missing, missingLines(l, 1, s.first.Seq-1, 0, s.first.At))
		}
		gaps = append(gaps, s.missing...)
		earlier = earlier || len(s.missing) > 0
	}
	if earlier {
		add(MsgCheckGapEarlier)
	}
	if len(damaged) > 0 {
		add(MsgCheckSkipped, len(damaged))
	}
	// A removal made unrecorded, as the ledger, the generation file or the
	// database marks it, whatever generation the database has reached since.
	var inc State
	if st != nil {
		inc = State{IncSince: st.IncSince, IncGen: st.IncGen}
	}
	if row != nil && !row.IncompleteSince.IsZero() {
		if since := row.IncompleteSince.Unix(); inc.IncSince == 0 || since < inc.IncSince {
			inc.IncSince = since
		}
		if row.IncompleteGen > inc.IncGen {
			inc.IncGen = row.IncompleteGen
		}
	}
	marks := unrecordedMarks(entries, inc)
	for _, e := range entries {
		if m, ok := unrecordedIn(e); ok && (inc.IncSince == 0 || m.IncSince < inc.IncSince) {
			inc.IncSince = m.IncSince
		}
	}
	if inc.IncSince != 0 {
		add(MsgCheckIncomplete, stamp(time.Unix(inc.IncSince, 0)))
	}
	gaps = append(gaps, marks...)
	accepted, days := acceptedGaps(entries), map[int64]bool{}
	for _, g := range gaps {
		at, ok := accepted[g.name]
		if !ok || !chk.Accepted[g.name] {
			r.Gaps, r.gaps = append(r.Gaps, g.name), append(r.gaps, g)
		} else if !days[at] {
			days[at] = true
			add(MsgCheckAccepted, stamp(time.Unix(at, 0)))
		}
	}
	add(MsgCheckPasskeys, chk.PasskeysPresent)
	add(MsgCheckCards, chk.CardsActive)
	add(MsgCheckOthers, chk.GrantsHeld)
	if chk.Owed > 0 {
		add(MsgCheckOwed, chk.Owed)
	}
	// A line the keys given cannot open, or a gap in the numbers, fails
	// the check as it makes the gateway's own start report a partial record,
	// until an administrator accepts it.
	made := (dir == "" || usable) && !v.Restored && unapplied == 0 &&
		chk.PasskeysPresent == 0 && chk.CardsActive == 0 && chk.GrantsHeld == 0 && chk.Owed == 0
	r.Holds, r.GapOnly = made && len(r.Gaps) == 0, made && len(r.Gaps) > 0
	switch {
	case r.GapOnly:
		add(MsgCheckGapOnly)
	case !r.Holds:
		add(MsgCheckFails)
	case len(recorded) == 0:
		add(MsgCheckNothing)
	default:
		add(MsgCheckHolds)
	}
	return r, nil
}

// removedGrants is what the removal e took away, for the check that the
// database does not hold it. The generation alone does not prove that: an
// entry the gateway could not read when it answered the restore was never
// made again, and the minutes then carry the generation past it. What was
// given again after the removal is not counted, by the time it was given.
//
// A kind a build registered (RegisterReplay) is not checked here, and
// neither is a suspension older than the admin log keeps the entry that
// would show it was lifted; both rest on the generation and on what is owed.
func removedGrants(e Entry, open func(string) (string, error)) []store.RemovedGrant {
	a := e.Args
	grant := func(kind store.RemovedGrantKind, args ...string) []store.RemovedGrant {
		return []store.RemovedGrant{{Kind: kind, Args: args, At: e.At}}
	}
	members := func(address string, lists []string) []store.RemovedGrant {
		var out []store.RemovedGrant
		for _, l := range lists {
			out = append(out, grant(store.RemovedMember, l, address)...)
		}
		return out
	}
	switch {
	case e.Kind == KindMember && len(a) == 2:
		return grant(store.RemovedMember, a...)
	case e.Kind == KindSync && len(a) > 1:
		var out []store.RemovedGrant
		for _, address := range a[1:] {
			out = append(out, members(address, a[:1])...)
		}
		return out
	case e.Kind == KindGuest && len(a) > 0:
		return append(members(a[0], a[1:]), grant(store.RemovedPasskeysOf, a[0])...)
	case e.Kind == KindGroup && len(a) == 1:
		return grant(store.RemovedGroup, a...)
	case e.Kind == KindInclude && len(a) == 2:
		return grant(store.RemovedInclude, a...)
	case e.Kind == KindDomain && len(a) == 2:
		return grant(store.RemovedDomain, a...)
	case e.Kind == KindReader && len(a) == 2:
		return grant(store.RemovedReader, a...)
	case e.Kind == KindRole && len(a) == 4:
		return grant(store.RemovedRole, a...)
	case e.Kind == KindRoleUntil && len(a) == 5:
		return grant(store.RemovedRoleUntil, a...)
	case e.Kind == KindSuspend && len(a) == 1 && time.Since(time.Unix(e.At, 0)) < config.AuditRetention:
		return grant(store.RemovedStanding, a...)
	case e.Kind == KindAuthenticator && len(a) == 2:
		id := sealedID
		if open != nil {
			id = SecretIDWith(open)
		}
		g := grant(store.RemovedAuthenticator, a[0])
		g[0].Same = func(sealed string) bool { return id(sealed) == a[1] }
		return g
	}
	return nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
