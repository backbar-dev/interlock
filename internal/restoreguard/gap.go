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
	"time"

	"github.com/backbar-dev/interlock/internal/logsafe"
)

// A gap in the record is named by what is missing, so that accepting it
// accepts nothing else: a run of a lineage's numbers, a damaged line by its
// hash, or the mark of a removal made unrecorded.

func missingLines(lineage string, from, to int64) string {
	return fmt.Sprintf("lines:%s:%d-%d", lineage, from, to)
}

func unrecordedGap(inc State) string {
	return fmt.Sprintf("unrecorded:%d:%d", inc.IncSince, inc.IncGen)
}

// readRecord reads the ledger once: every line that parses, those of them
// that open, and the name of each line that does not do both.
func readRecord(dir string, open func(string) (string, error)) (raw, opened []Entry, damaged []string, err error) {
	data, err := os.ReadFile(ledgerPath(dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil, err
	}
	seen := map[string]int{}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		if e, ok := parseLine(line); ok {
			raw = append(raw, e)
			if o, bad := openEntries([]Entry{e}, open); bad == 0 {
				opened = append(opened, o...)
				continue
			}
		}
		h := sha256.Sum256(line)
		name := "line:" + hex.EncodeToString(h[:16])
		seen[name]++
		damaged = append(damaged, fmt.Sprintf("%s:%d", name, seen[name]))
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
// names every gap the check finds now, with the time, and checks again. It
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
	if _, err := g.appendLocked(ctx, Entry{Lineage: lineage, Gen: gen, At: g.now().Unix(), Kind: KindAccepted, Args: r.Gaps}); err != nil {
		return r, err
	}
	return Inspect(g.dir, dbPath, g.open)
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
	at, ok := acceptedGaps(entries)[unrecordedGap(g.inc)]
	if !ok || time.Unix(at, 0).After(g.now().Add(-ledgerKeep)) {
		return
	}
	if err := g.db.ClearIncomplete(ctx); err != nil {
		slog.Error(LogIncomplete, "err", logsafe.Err(err))
		return
	}
	g.inc = State{}
}
