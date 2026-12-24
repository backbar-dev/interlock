package restoreguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/backbar-dev/interlock/internal/logsafe"
)

// gap is a gap in the record. It is named by what is missing, so that
// accepting it accepts nothing else: a run of a lineage's numbers, a damaged
// line by its hash, or the mark of a removal made unrecorded. says is what
// an administrator who accepts it is told, and before and after are the times
// of the lines on either side of it (0: there is none).
//
// Two rules hold for everything the check rests on. What it relies on is in
// the ledger or in the database, since the generation file never leaves the
// server. The highest line number does not leave it either, but only until the
// next line, which leaves the gap in the ledger. What an administrator accepted
// counts only for the database it was accepted for: a backup from before the
// acceptance lacks what they then removed by hand, so the acceptance is kept in
// the ledger and in the database, and must be in both.
type gap struct {
	name, says    string
	before, after int64
}

func missingLines(lineage string, from, to int64, before, after int64) gap {
	g := gap{name: fmt.Sprintf("lines:%s:%d-%d", lineage, from, to), says: fmt.Sprintf(MsgAcceptedLines, from, to), before: before, after: after}
	if from == to {
		g.says = fmt.Sprintf(MsgAcceptedLine, from)
	}
	return g
}

// lines are what an administrator who has accepted the gap is told.
func (g gap) lines() []string {
	at := func(t int64) string { return stamp(time.Unix(t, 0)) }
	switch {
	case g.before != 0 && g.after != 0:
		return []string{g.says, fmt.Sprintf(MsgAcceptedBetween, at(g.before), at(g.after))}
	case g.before != 0:
		return []string{g.says, fmt.Sprintf(MsgAcceptedAfter, at(g.before))}
	case g.after != 0:
		return []string{g.says, fmt.Sprintf(MsgAcceptedBefore, at(g.after))}
	}
	return []string{g.says}
}

func unrecordedGap(inc State) string {
	return fmt.Sprintf("unrecorded:%d:%d", inc.IncSince, inc.IncGen)
}

// unrecordedIn is the mark of an incomplete record that e holds.
func unrecordedIn(e Entry) (State, bool) {
	if e.Kind != KindUnrecorded || len(e.Args) != 2 {
		return State{}, false
	}
	since, err1 := strconv.ParseInt(e.Args[0], 10, 64)
	gen, err2 := strconv.ParseInt(e.Args[1], 10, 64)
	return State{IncSince: since, IncGen: gen}, err1 == nil && err2 == nil && since != 0
}

// unrecordedMarks are the marks in the ledger, and inc, the one in the
// generation file or the database, which the ledger may not hold yet.
func unrecordedMarks(entries []Entry, inc State) []gap {
	var out []gap
	mark := func(m State, before, after int64) {
		name := unrecordedGap(m)
		if !slices.ContainsFunc(out, func(g gap) bool { return g.name == name }) {
			out = append(out, gap{name: name, says: fmt.Sprintf(MsgAcceptedUnrecorded, stamp(time.Unix(m.IncSince, 0))), before: before, after: after})
		}
	}
	var before int64
	for _, e := range entries {
		if m, ok := unrecordedIn(e); ok {
			mark(m, before, e.At)
		}
		before = e.At
	}
	if inc.IncSince != 0 {
		mark(inc, before, 0)
	}
	return out
}

// readRecord reads the ledger once: every line that parses, those of them
// that open, and each line that does not do both.
func readRecord(dir string, open func(string) (string, error)) (raw, opened []Entry, damaged []gap, err error) {
	data, err := os.ReadFile(ledgerPath(dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil, err
	}
	seen := map[string]int{}
	var before int64
	follows := 0 // the damaged lines before this one have the line after them
	for _, line := range bytes.Split(data, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		if e, ok := parseLine(line); ok {
			raw = append(raw, e)
			if o, bad := openEntries([]Entry{e}, open); bad == 0 {
				opened = append(opened, o...)
				before = e.At
				for ; follows < len(damaged); follows++ {
					damaged[follows].after = e.At
				}
				continue
			}
		}
		h := sha256.Sum256(line)
		name := "line:" + hex.EncodeToString(h[:16])
		seen[name]++
		damaged = append(damaged, gap{name: fmt.Sprintf("%s:%d", name, seen[name]), says: MsgAcceptedDamaged, before: before})
	}
	return raw, opened, damaged, nil
}

// acceptedGaps is when each accepted gap was first accepted.
func acceptedGaps(entries []Entry) map[string]int64 {
	out := map[string]int64{}
	for _, e := range entries {
		if e.Kind != KindAccepted {
			continue
		}
		for _, name := range e.Args {
			if _, ok := out[name]; !ok {
				out[name] = e.At
			}
		}
	}
	return out
}

// AcceptGap is -accept-record-gap: it adds a sealed line to the ledger that
// names every gap the check finds now, with the time, then writes the same to
// the database, and checks again. The report begins with each gap. It
// adds nothing while a restore waits for the gateway's answer, which is when
// the gateway makes the removals it can read. It may run beside the gateway.
func (g *Guard) AcceptGap(ctx context.Context, dbPath string) (Report, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	r, err := Inspect(g.dir, dbPath, g.open)
	switch {
	case err != nil:
		return r, err
	case r.Pending:
		r.Lines = append(r.Lines, MsgAcceptPending)
		return r, nil
	case len(r.Gaps) == 0:
		r.Lines = append(r.Lines, MsgAcceptNothing)
		return r, nil
	}
	lineage, gen, ok := g.currentLocked(ctx)
	if !g.usable() || !ok {
		return r, errors.New("restore guard: there is no record of removals to write to")
	}
	now := g.now()
	if _, err := g.appendLocked(ctx, Entry{Lineage: lineage, Gen: gen, At: now.Unix(), Kind: KindAccepted, Args: r.Gaps}); err != nil {
		return r, err
	}
	g.keepLines()
	if err := g.db.AcceptGaps(ctx, r.Gaps, now); err != nil {
		return r, err
	}
	var told []string
	for _, a := range r.gaps {
		told = append(told, a.lines()...)
	}
	r, err = Inspect(g.dir, dbPath, g.open)
	r.Lines = append(told, r.Lines...)
	return r, err
}

// forgetAccepted takes off the mark of an incomplete record once its
// acceptance is about to be pruned: every backup from before it is gone too.
func (g *Guard) forgetAccepted(ctx context.Context) {
	if g.inc.IncSince == 0 || g.restored {
		return
	}
	entries, _, _, err := g.ledger()
	if err != nil {
		return
	}
	name := unrecordedGap(g.inc)
	here, err := g.db.AcceptedGaps(ctx)
	at, ok := acceptedGaps(entries)[name]
	if err != nil || !ok || !here[name] || time.Unix(at, 0).After(g.now().Add(-ledgerKeep)) {
		return
	}
	if err := g.db.ClearIncomplete(ctx); err != nil {
		slog.Error(LogIncomplete, "err", logsafe.Err(err))
		return
	}
	g.inc = State{}
}
