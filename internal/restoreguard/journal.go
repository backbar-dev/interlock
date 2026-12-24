package restoreguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/logsafe"
)

// The kinds of recorded removal, and their arguments (Entry.Args).
const (
	KindPasskey       = "passkey"       // credential ID, base64url
	KindCard          = "card"          // the withdrawn card's token hash
	KindCardReplaced  = "card-replaced" // the replaced card's old token hash
	KindAuthenticator = "authenticator" // address, the replaced secret's name (Guard.SetSecretID)
	KindMember        = "member"        // list, address
	KindSync          = "sync"          // list, addresses...
	KindGroup         = "group"         // name
	KindInclude       = "include"       // group, included group
	KindDomain        = "domain"        // group, domain
	KindRole          = "role"          // app, role, kind, holder
	KindRoleUntil     = "role-until"    // app, role, kind, holder, the new end (Unix seconds)
	KindReader        = "reader"        // app, group
	KindGuest         = "guest"         // address, the lists it was taken off
	// KindSuspend is an address's access suspended (standing): the address,
	// with any +tag removed. It is replayed by writing the suspension again
	// and ending the address's sessions. Restoring access is never recorded,
	// since a replay only narrows what is held.
	KindSuspend = "suspend" // address
	// KindCheckpoint marks how far the ledger reaches: written at each
	// start and every hour, it repeats nothing.
	KindCheckpoint = "checkpoint"
	// KindVoid voids the intent line whose number it names: the removal it
	// announced failed.
	KindVoid = "void"
	// KindAccepted records that an administrator accepted the gaps it names
	// (AcceptGap): the check passes over those, and over no other.
	KindAccepted = "accepted"
	// KindUnrecorded is the mark of an incomplete record (State.IncSince,
	// IncGen), written before the next line that can be, so that a copy of
	// the ledger says it too.
	KindUnrecorded = "unrecorded"
)

// Entry is one recorded removal, or a checkpoint: a line of the ledger.
// With the gateway's keys set (SetKeyring), the line holds the lineage, the
// generation and the time in clear, and the kind and arguments only in
// Sealed, which repeats the three and is checked against them when it is
// opened; the ledger can then be copied off the server (the platform's log
// export) without revealing an address, a credential or a token, and a line
// written by anyone without the key is not accepted.
//
// Seq numbers a lineage's lines from 1 without a gap, in clear and inside
// the seal, so that a copy missing a line is known to stop short there.
type Entry struct {
	Lineage string   `json:"l"`
	Seq     int64    `json:"n"`
	Gen     int64    `json:"g"`
	At      int64    `json:"t"`
	Kind    string   `json:"k,omitempty"`
	Args    []string `json:"a,omitempty"`
	Sealed  string   `json:"s,omitempty"`
}

// sealedBody is what Entry.Sealed holds.
type sealedBody struct {
	Lineage string   `json:"l"`
	Seq     int64    `json:"n"`
	Gen     int64    `json:"g"`
	At      int64    `json:"t"`
	Kind    string   `json:"k"`
	Args    []string `json:"a,omitempty"`
}

// sealEntry seals e's kind and arguments with seal.
func sealEntry(e Entry, seal func(string) (string, error)) (Entry, error) {
	body, err := json.Marshal(sealedBody{Lineage: e.Lineage, Seq: e.Seq, Gen: e.Gen, At: e.At, Kind: e.Kind, Args: e.Args})
	if err != nil {
		return e, err
	}
	sealed, err := seal(string(body))
	if err != nil {
		return e, err
	}
	return Entry{Lineage: e.Lineage, Seq: e.Seq, Gen: e.Gen, At: e.At, Sealed: sealed}, nil
}

// openEntries opens each sealed entry with open, and counts as bad each that
// does not open, or whose clear fields differ from its sealed ones. With
// open set, an entry in clear is bad too: only the gateway writes the
// ledger, and it seals every line. With open nil (a test, a tool with no
// keys) clear entries are taken as they are and sealed ones are bad.
func openEntries(raw []Entry, open func(string) (string, error)) ([]Entry, int) {
	var out []Entry
	bad := 0
	for _, e := range raw {
		if e.Sealed == "" {
			if open != nil {
				bad++
				continue
			}
			out = append(out, e)
			continue
		}
		if open == nil {
			bad++
			continue
		}
		plain, err := open(e.Sealed)
		var b sealedBody
		if err != nil || json.Unmarshal([]byte(plain), &b) != nil || b.Kind == "" ||
			b.Lineage != e.Lineage || b.Seq != e.Seq || b.Gen != e.Gen || b.At != e.At {
			bad++
			continue
		}
		out = append(out, Entry{Lineage: b.Lineage, Seq: b.Seq, Gen: b.Gen, At: b.At, Kind: b.Kind, Args: b.Args})
	}
	return out, bad
}

// The files in the guard directory. The ledger has a directory of its own,
// so that the platform can copy it off the server without the generation
// file, which must never be restored.
const (
	stateFile  = "generation"
	linesFile  = "lines"
	ledgerDir  = "ledger"
	ledgerFile = "revocations.jsonl"
)

// readLines reads the highest number written to the ledger for st's lineage. It
// has a file of its own, "v1 LINEAGE NUMBER", so that an earlier release, which
// takes the generation file in one form only, still reads that one after a
// rollback. A number of another lineage counts another record, and is passed
// over.
//
// 0 means not known: the ledger is then taken as it is. So it is on the first
// start after an update from a release that kept no number, and after a
// rollback the number may be behind the ledger, which is no gap either. A file
// that has vanished since looks like that first start, and nothing outside the
// ledger's own lines, whose form an earlier release reads, says otherwise. It
// raises no alarm, and neither does one that cannot be read, which is logged.
// The next line writes it again.
func readLines(dir string, st *State) (int64, error) {
	data, err := os.ReadFile(filepath.Join(dir, linesFile))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if f := strings.Fields(string(data)); len(f) == 3 && f[0] == "v1" {
		if n, err := strconv.ParseInt(f[2], 10, 64); err == nil && n >= 0 {
			if st == nil || f[1] != st.Lineage {
				return 0, nil
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("%s: not a line number", filepath.Join(dir, linesFile))
}

func writeLines(dir, lineage string, n int64) error {
	return writeAtomic(dir, linesFile, fmt.Appendf(nil, "v1 %s %d\n", lineage, n))
}

// writeLinesFile writes the number's file; tests replace it to make the write
// fail.
var writeLinesFile = writeLines

// keepLines writes the highest number of the directory's lineage, once the
// lines are in the ledger: a crash between the two leaves the number behind the
// ledger, which is no gap. A failure is logged, and the next minute tries again.
func (g *Guard) keepLines() {
	if !g.usable() || g.st == nil || g.top[g.st.Lineage] <= g.linesKept {
		return
	}
	g.takeUpLines()
	n := g.top[g.st.Lineage]
	if n <= g.linesKept {
		return
	}
	if err := writeLinesFile(g.dir, g.st.Lineage, n); err != nil {
		slog.Error(LogWrite, "err", logsafe.Err(err))
		return
	}
	g.linesKept, g.replaced = n, false
}

// takeUpLines takes up a higher number that another process has written, so that
// its lines count, though the ledger has lost them, and its number is never
// lowered. A number that cannot be read is written again.
func (g *Guard) takeUpLines() {
	if g.st == nil || g.replaced {
		return
	}
	if n, _ := readLines(g.dir, g.st); n > g.linesKept {
		g.linesKept = n
		g.top[g.st.Lineage] = max(g.top[g.st.Lineage], n)
	}
}

// ledgerPath is the ledger's file in the guard directory dir.
func ledgerPath(dir string) string { return filepath.Join(dir, ledgerDir, ledgerFile) }

// ledgerKeep is how long an entry is kept: longer than any backup is.
const ledgerKeep = 400 * 24 * time.Hour

// readLedger reads every entry, and counts the lines that do not parse (a
// crash part-way through an append leaves at most one). A missing file is
// an empty ledger.
func readLedger(dir string) ([]Entry, int, error) {
	data, err := os.ReadFile(ledgerPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var out []Entry
	bad := 0
	// Split by hand, so that a line of any length is read, and one that does
	// not parse is skipped and counted like any other.
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		e, ok := parseLine(line)
		if !ok {
			bad++
			continue
		}
		out = append(out, e)
	}
	return out, bad, nil
}

// appendLedger appends e and waits for it to reach the disk. A file that does
// not end a line has one ended first, so that e has a line of its own.
func appendLedger(dir string, e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, ledgerDir), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(ledgerPath(dir), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	fi, err := f.Stat()
	if err == nil && fi.Size() > 0 {
		last := make([]byte, 1)
		if _, err = f.ReadAt(last, fi.Size()-1); err == nil && last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// pruneLedger drops the entries older than ledgerKeep from the start of each
// lineage, rewriting the file only when there is something to drop. The
// newest of them is kept while a later line is, so that a lineage that does
// not begin at its first line begins at one older than ledgerKeep, unless
// lines have been lost (span). A line that cannot be read has no date, so it
// is dropped with the next line that can.
func pruneLedger(dir string, now time.Time) error {
	data, err := os.ReadFile(ledgerPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cut := now.Add(-ledgerKeep).Unix()
	lines := bytes.SplitAfter(data, []byte("\n"))
	// Where each lineage is kept from: the line of it before its first line
	// to keep, so that dates out of order leave no gap.
	from, before := map[string]int{}, map[string]int{}
	for i, line := range lines {
		e, ok := parseLine(line)
		if !ok {
			continue
		}
		if e.At >= cut {
			if _, found := from[e.Lineage]; !found {
				from[e.Lineage] = i
				if b, older := before[e.Lineage]; older {
					from[e.Lineage] = b
				}
			}
		}
		before[e.Lineage] = i
	}
	var kept [][]byte
	dropped, keep := false, true
	for i, line := range slices.Backward(lines) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if e, ok := parseLine(line); ok {
			at, found := from[e.Lineage]
			keep = found && i >= at
		}
		if keep {
			kept = append(kept, line)
		} else {
			dropped = true
		}
	}
	if !dropped {
		return nil
	}
	slices.Reverse(kept)
	return writeAtomic(filepath.Join(dir, ledgerDir), ledgerFile, bytes.Join(kept, nil))
}

// parseLine reads one line of the ledger.
func parseLine(line []byte) (Entry, bool) {
	var e Entry
	err := json.Unmarshal(line, &e)
	return e, err == nil && (e.Kind != "" || e.Sealed != "")
}

// writeAtomic replaces dir/name with data: a crash leaves the old file or the
// new one, never a part.
func writeAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ReadLedger reads the ledger in the guard directory dir and opens its
// lines with open, the gateway's at-rest keyring's Open; it returns the
// entries and the number of lines it could not read or open.
func ReadLedger(dir string, open func(string) (string, error)) ([]Entry, int, error) {
	raw, bad, err := readLedger(dir)
	if err != nil {
		return nil, 0, err
	}
	out, unopened := openEntries(raw, open)
	return out, bad + unopened, nil
}

// resealLedger seals again, under the current key, every line that opens
// only with the previous one (openWhich reports whether the current key
// opened it), in one atomic replacement of the file, so that the ledger is
// all under the current key once a rotation retires the previous key. A line
// that opens with neither is kept as it is. It reports how many it sealed
// again.
func resealLedger(dir string, openWhich func(string) (string, bool, error), seal func(string) (string, error)) (int, error) {
	raw, _, err := readLedger(dir)
	if err != nil || len(raw) == 0 {
		return 0, err
	}
	data, err := os.ReadFile(ledgerPath(dir))
	if err != nil {
		return 0, err
	}
	n := 0
	var b bytes.Buffer
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e Entry
		if json.Unmarshal(line, &e) == nil && e.Sealed != "" {
			if plain, current, err := openWhich(e.Sealed); err == nil && !current {
				if sealed, err := seal(plain); err == nil {
					e.Sealed = sealed
					if line, err = json.Marshal(e); err != nil {
						return 0, err
					}
					n++
				}
			}
		}
		b.Write(append(line, '\n'))
	}
	if n == 0 {
		return 0, nil
	}
	return n, writeAtomic(filepath.Join(dir, ledgerDir), ledgerFile, b.Bytes())
}
