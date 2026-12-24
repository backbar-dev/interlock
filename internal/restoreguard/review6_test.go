package restoreguard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

// lastRemoval is a gateway with a ward of three, whose last line of the ledger
// is a removal: the generation has moved on, and no checkpoint follows.
func lastRemoval(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	ctx := context.Background()
	if err := e.st.CreateGroupOfKind(ctx, "ward", "ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AddGroupMembers(ctx, "ward", []string{"a@example.com", "b@example.com", "c@example.com"}); err != nil {
		t.Fatal(err)
	}
	e.hour()
	e.remove("a@example.com")
	return e
}

func (e *env) remove(address string) {
	e.t.Helper()
	if err := e.g.Wrap(e.st).RemoveGroupMember(context.Background(), "ward", address); err != nil {
		e.t.Fatal(err)
	}
}

// cut takes the last n lines off the ledger.
func (e *env) cut(n int) {
	e.t.Helper()
	lines := bytes.SplitAfter(bytes.TrimSpace(e.ledgerFile()), []byte("\n"))
	copyLedger(e.t, bytes.Join(lines[:len(lines)-n], nil), e.dir)
}

func (e *env) state() State {
	e.t.Helper()
	st, err := readState(e.dir)
	if err != nil || st == nil {
		e.t.Fatal(st, err)
	}
	return *st
}

// number is what the number's file holds.
func (e *env) number() int64 {
	e.t.Helper()
	st := e.state()
	n, err := readLines(e.dir, &st)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// lastLine is the highest number in the ledger.
func (e *env) lastLine() int64 {
	e.t.Helper()
	return slices.Max(numbersOf(e.t, e.dir))
}

// TestLinesLostWhileStopped: whole lines lost from the end of the ledger while
// the gateway is stopped, or the whole ledger, are a gap like any other: the
// check finds it before and after the next start, and one acceptance covers it.
func TestLinesLostWhileStopped(t *testing.T) {
	for _, c := range []struct {
		name string
		lose func(e *env)
	}{
		{"the last line", func(e *env) { e.cut(1) }},
		{"the last two", func(e *env) { e.cut(2) }},
		{"every line", func(e *env) { copyLedger(e.t, nil, e.dir) }},
		{"the file", func(e *env) { os.Remove(ledgerPath(e.dir)) }},
	} {
		for _, first := range []string{"accepted before the start", "accepted after it"} {
			t.Run(c.name+", "+first, func(t *testing.T) {
				e := lastRemoval(t)
				backup := e.backup()
				e.remove("b@example.com")
				e.stop()
				c.lose(e)
				r := e.inspect()
				if r.Holds || !r.GapOnly || len(r.Gaps) != 1 {
					t.Fatalf("before the start: %+v", r)
				}
				gap := r.Gaps[0]
				if first == "accepted before the start" {
					st, err := store.OpenSQLite(e.dbPath)
					if err != nil {
						t.Fatal(err)
					}
					e.st, e.g = st, Open(e.dir, st, e.now)
					e.g.SetKeyring(e.kr.Seal, e.kr.Open)
					if err := e.g.LoadRow(context.Background()); err != nil {
						t.Fatal(err)
					}
					if r := e.accept(); !r.Holds {
						t.Fatalf("once accepted: %+v", r)
					}
				}
				e.start()
				e.remove("c@example.com")
				if first != "accepted before the start" {
					if r := e.inspect(); r.Holds || !r.GapOnly || !slices.Contains(r.Gaps, gap) {
						t.Fatalf("after the start: %+v, want %s", r, gap)
					}
					e.accept()
				}
				e.wantHolds(true, "once accepted")
				e.stop()
				e.start()
				e.wantHolds(true, "after a restart")

				// The removal of b is lost, so a restore must not say that the
				// record is whole.
				e.putBack(backup)
				st, err := store.OpenSQLite(e.dbPath)
				if err != nil {
					t.Fatal(err)
				}
				e.st = st
				if v, _ := e.start(); !v.Restored || !v.Partial {
					t.Errorf("a restore after the loss: %+v", v)
				}
			})
		}
	}
}

// TestRestoreOverLostLines: a restore that is answered on a ledger cut short
// while the gateway was stopped reports a partial record.
func TestRestoreOverLostLines(t *testing.T) {
	e := lastRemoval(t)
	backup := e.backup()
	e.remove("b@example.com")
	e.hour()
	e.putBack(backup)
	e.cut(2)
	e.respondPartial()
	if r := e.inspect(); r.Holds || !r.GapOnly || len(r.Gaps) != 1 {
		t.Errorf("after the answer: %+v", r)
	}
}

func (e *env) respondPartial() {
	e.t.Helper()
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	v, entries := e.start()
	if !v.Restored || !v.Partial {
		e.t.Fatalf("%+v", v)
	}
	e.respond(entries)
}

// TestCrashBetweenLineAndNumber: a stop after any write of the ledger or of the
// generation file leaves no gap, at the check or after the next start.
func TestCrashBetweenLineAndNumber(t *testing.T) {
	scene := func(t *testing.T, from int) (*env, bool) {
		e := lastRemoval(t)
		n := 0
		writeStateFile = func(dir string, st State) error {
			if n++; n >= from {
				return errors.New("stopped")
			}
			return writeState(dir, st)
		}
		writeLinesFile = func(dir, lineage string, line int64) error {
			if n++; n >= from {
				return errors.New("stopped")
			}
			return writeLines(dir, lineage, line)
		}
		defer func() { writeStateFile, writeLinesFile = writeState, writeLines }()
		for range 2 {
			e.clock = e.clock.Add(time.Hour)
			_, _ = e.g.Tick(context.Background()) // it says that the write failed
			e.remove("b@example.com")
		}
		e.st.Close()
		e.st = nil
		return e, n >= from
	}
	for from := 1; ; from++ {
		e, stopped := scene(t, from)
		if e.number() > e.lastLine() {
			t.Fatalf("write %d: the number %d is ahead of the ledger's %d", from, e.number(), e.lastLine())
		}
		if r := e.inspect(); len(r.Gaps) != 0 {
			t.Errorf("stopped at write %d: %+v", from, r)
		}
		e.start()
		e.wantHolds(true, "after the next start")
		unbroken(t, numbersOf(t, e.dir))
		if got, want := e.number(), e.lastLine(); got != want {
			t.Errorf("stopped at write %d: the number is %d, want %d", from, got, want)
		}
		if !stopped {
			if from < 8 {
				t.Errorf("only %d writes", from-1)
			}
			break
		}
	}
}

// TestNumberIsKeptBeforeTheRemoval: a process that ends before the generation
// moves on has kept the number of its line already.
func TestNumberIsKeptBeforeTheRemoval(t *testing.T) {
	e := lastRemoval(t)
	err := e.g.Revoke(context.Background(), member("b@example.com"), func() error {
		if got, want := e.number(), e.lastLine(); got != want {
			t.Errorf("the number is %d as the removal is made, want %d", got, want)
		}
		return errors.New("refused")
	})
	if err == nil {
		t.Fatal("the removal was made")
	}
	if got, want := e.number(), e.lastLine(); got != want {
		t.Errorf("the number is %d after the void, want %d", got, want)
	}
	if e.hour(); e.number() != e.lastLine() {
		t.Error("the number does not count the hour's checkpoint")
	}
}

// TestNumberUnknown: with no number, as after an update from a release that kept
// none, or one that cannot be read, the first start takes the ledger as it is,
// writes its number, and notices a loss from then on.
func TestNumberUnknown(t *testing.T) {
	for name, spoil := range map[string]func(path string) error{
		"missing": os.Remove,
		"empty":   func(path string) error { return os.WriteFile(path, nil, 0o600) },
		"damaged": func(path string) error { return os.WriteFile(path, []byte("v1 garbage\n"), 0o600) },
		"a directory": func(path string) error {
			return errors.Join(os.Remove(path), os.Mkdir(path, 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := lastRemoval(t)
			e.stop()
			path := filepath.Join(e.dir, linesFile)
			if err := spoil(path); err != nil {
				t.Fatal(err)
			}
			e.wantHolds(true, "before the start")
			if got := slices.Contains(e.inspect().Lines, MsgCheckNoLines); got != (name != "missing") {
				t.Errorf("the check says that the number cannot be read: %v", got)
			}
			if v, _ := e.start(); v.Restored {
				t.Fatalf("%+v", v)
			}
			e.wantHolds(true, "after it")
			unbroken(t, numbersOf(t, e.dir))
			if name == "a directory" {
				return // nothing can be written over it, and it stops nothing
			}
			if got, want := e.number(), e.lastLine(); got != want {
				t.Fatalf("the number is %d, want %d", got, want)
			}
			if slices.Contains(e.inspect().Lines, MsgCheckNoLines) {
				t.Error("the check still says that the number cannot be read")
			}
			e.stop()
			e.cut(1)
			e.wantHolds(false, "once a line is lost")
		})
	}
}

// TestBackAndForwardAgain: an earlier release writes lines and leaves the number
// as it was. That is no gap, and the next start of this one takes up the higher
// number; lines lost after that are one.
func TestBackAndForwardAgain(t *testing.T) {
	e := lastRemoval(t)
	was := e.number()
	writeLinesFile = func(string, string, int64) error { return nil }
	t.Cleanup(func() { writeLinesFile = writeLines })
	e.stop()
	e.start()
	e.remove("b@example.com")
	e.hour()
	e.stop()
	writeLinesFile = writeLines
	if e.number() != was || e.lastLine() < was+3 {
		t.Fatalf("not behind: the number is %d, and the last line %d", e.number(), e.lastLine())
	}
	e.wantHolds(true, "with the number behind the ledger")
	e.start()
	e.wantHolds(true, "after the next start")
	unbroken(t, numbersOf(t, e.dir))
	if got, want := e.number(), e.lastLine(); got != want {
		t.Fatalf("the number is %d, want %d", got, want)
	}
	e.stop()
	e.cut(1)
	e.wantHolds(false, "once a line is lost")
}

// TestNumberOfAnotherRecord: a number copied from another gateway's guard counts
// nothing here, and is written over; a whole guard folder copied keeps its own.
func TestNumberOfAnotherRecord(t *testing.T) {
	e := lastRemoval(t)
	if err := writeLines(e.dir, newLineage(), 900); err != nil {
		t.Fatal(err)
	}
	e.stop()
	e.wantHolds(true, "with another record's number")
	e.start()
	e.wantHolds(true, "after a start")
	unbroken(t, numbersOf(t, e.dir))
	if got, want := e.number(), e.lastLine(); got != want {
		t.Fatalf("the number is %d, want %d", got, want)
	}

	// The folder as a whole, put back from an earlier copy.
	copied := filepath.Join(t.TempDir(), "guard")
	if err := os.CopyFS(copied, os.DirFS(e.dir)); err != nil {
		t.Fatal(err)
	}
	e.hour()
	e.stop()
	e.dir = copied
	e.wantHolds(true, "with an earlier copy of the folder")
	e.start()
	e.wantHolds(true, "after a start on it")
}

// TestNumberFromAnotherProcess: a command's lines count, though the gateway
// has not written since, and neither lowers what the other wrote.
func TestNumberFromAnotherProcess(t *testing.T) {
	e := lastRemoval(t)
	if err := e.st.SetTOTPSecret(context.Background(), "ada@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	gen := e.state().Gen
	removeBeside(t, e, "ada@example.com")
	want := e.lastLine()
	if n, st := e.number(), e.state(); n != want || st.Gen < gen {
		t.Fatalf("after the command: %d and %+v, want line %d", n, st, want)
	}
	e.minutes(1)
	if got := e.number(); got != want {
		t.Fatalf("the gateway's next minute wrote %d, want %d", got, want)
	}
	e.stop()
	e.cut(1)
	e.wantHolds(false, "with the command's line lost")
}

// TestLedgerPutBackIsNoLoss: on a rebuilt host the gateway has started once,
// and its first lines are replaced by the old host's ledger. That is no gap,
// though the number cannot be written at first; a line lost after it is one.
func TestLedgerPutBackIsNoLoss(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	for _, fails := range []bool{false, true} {
		e := newEnv(t)
		e.kr = kr
		e.clock = e.clock.Add(24 * time.Hour)
		e.start()
		e.hour()
		e.putBack(backup)
		copyLedger(t, ledger, e.dir)
		if e.number() == 0 {
			t.Fatal("the new host has written no line")
		}
		entries := e.markedStart()
		if fails {
			writeLinesFile = func(string, string, int64) error { return errors.New("refused") }
		}
		e.respond(entries)
		writeLinesFile = writeLines
		e.minutes(1)
		if got, want := e.number(), slices.Max(numbersIn(t, e)); got != want {
			t.Errorf("failing %v: the number is %d, want %d", fails, got, want)
		}
		e.wantHolds(true, "after the ledger is put back")
		e.stop()
		e.start()
		e.wantHolds(true, "after a restart")
		e.stop()
		e.cut(1)
		e.wantHolds(false, "once a line is lost after it")
	}
}

// numbersIn are the numbers of the directory's own lineage.
func numbersIn(t *testing.T, e *env) []int64 {
	t.Helper()
	raw, _, err := readLedger(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, x := range raw {
		if x.Lineage == e.state().Lineage {
			out = append(out, x.Seq)
		}
	}
	return out
}

// TestGenerationFileIsAsReleased: with lines written, a removal marked and a
// restart, the generation file has only the forms that every release reads.
func TestGenerationFileIsAsReleased(t *testing.T) {
	form := regexp.MustCompile(`^v1 \S+ \d+( incomplete \d+ \d+)?\n$`)
	e := lastRemoval(t)
	check := func(when string) {
		t.Helper()
		if data, err := os.ReadFile(filepath.Join(e.dir, stateFile)); err != nil || !form.Match(data) {
			t.Errorf("%s: %q, %v", when, data, err)
		}
	}
	check("after a removal")
	e.unrecorded()
	e.hour()
	check("with the mark")
	e.stop()
	e.start()
	check("after a restart")
}

// TestCommandsLinesLostWhileRunning: a command's lines that are lost before the
// running gateway writes again leave a gap; it does not use their numbers. An
// earlier ledger that is put back with its own time is such a loss too.
func TestCommandsLinesLostWhileRunning(t *testing.T) {
	for _, how := range []string{"the last line", "the file", "put back with its time"} {
		e := lastRemoval(t)
		before, err := os.Stat(ledgerPath(e.dir))
		if err != nil {
			t.Fatal(err)
		}
		earlier := e.ledgerFile()
		if err := e.st.SetTOTPSecret(context.Background(), "ada@example.com", "sealed"); err != nil {
			t.Fatal(err)
		}
		removeBeside(t, e, "ada@example.com")
		was := e.number()
		switch how {
		case "the last line":
			e.cut(1)
		case "the file":
			os.Remove(ledgerPath(e.dir))
		default:
			copyLedger(t, earlier, e.dir)
			if err := os.Chtimes(ledgerPath(e.dir), before.ModTime(), before.ModTime()); err != nil {
				t.Fatal(err)
			}
		}
		e.remove("b@example.com")
		if got := e.number(); got <= was {
			t.Errorf("%s: the number went from %d to %d", how, was, got)
		}
		e.wantHolds(false, how+", after the gateway's next line")
	}
}

// marks counts the marks of an incomplete record in the ledger.
func (e *env) marks() int {
	e.t.Helper()
	entries, _, err := ReadLedger(e.dir, e.openFn())
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, x := range entries {
		if _, ok := unrecordedIn(x); ok {
			n++
		}
	}
	return n
}

// TestCommandWritesTheDatabasesMark: a mark that only the database holds
// reaches the ledger with the next removal a command makes.
func TestCommandWritesTheDatabasesMark(t *testing.T) {
	ctx := context.Background()
	e := lastRemoval(t)
	if err := e.st.SetTOTPSecret(ctx, "ada@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.MarkIncomplete(ctx, e.clock, e.state().Gen); err != nil {
		t.Fatal(err)
	}
	removeBeside(t, e, "ada@example.com")
	if n := e.marks(); n != 1 {
		t.Errorf("the ledger holds %d marks, want 1", n)
	}
}

// TestRunningGatewayWritesTheDatabasesMark: one that a command left in the
// database reaches the generation file at the gateway's next minute, and the
// ledger with its next line.
func TestRunningGatewayWritesTheDatabasesMark(t *testing.T) {
	e := lastRemoval(t)
	if err := e.st.MarkIncomplete(context.Background(), e.clock, e.state().Gen); err != nil {
		t.Fatal(err)
	}
	e.minutes(1)
	if e.state().IncSince == 0 {
		t.Error("the generation file holds no mark")
	}
	e.remove("b@example.com")
	if n := e.marks(); n != 1 {
		t.Errorf("the ledger holds %d marks, want 1", n)
	}
}

// TestCheckReadsTheLedgersMark: a mark that only the ledger holds, as in a
// copy put back elsewhere, fails the check, and the check says since when.
func TestCheckReadsTheLedgersMark(t *testing.T) {
	e := lastRemoval(t)
	since := e.clock
	e.unrecorded()
	e.hour()
	e.stop()
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ClearIncomplete(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	s := e.state()
	s.IncSince, s.IncGen = 0, 0
	if err := writeState(e.dir, s); err != nil {
		t.Fatal(err)
	}
	r := e.inspect()
	if r.Holds || !r.GapOnly || len(r.Gaps) != 1 || !strings.HasPrefix(r.Gaps[0], "unrecorded:") {
		t.Errorf("the ledger's mark is no gap: %+v", r)
	}
	if !slices.Contains(r.Lines, strings.Replace(MsgCheckIncomplete, "%s", stamp(since), 1)) {
		t.Errorf("the check does not say since when: %q", r.Lines)
	}
}

// TestMarkIsWrittenAgainWhenLost: a ledger that has lost the mark under a
// running gateway is given it again before the next line.
func TestMarkIsWrittenAgainWhenLost(t *testing.T) {
	for name, lose := range map[string]func(e *env, before []byte){
		"an earlier copy": func(e *env, before []byte) { copyLedger(e.t, before, e.dir) },
		"no file":         func(e *env, _ []byte) { os.Remove(ledgerPath(e.dir)) },
	} {
		t.Run(name, func(t *testing.T) {
			e := lastRemoval(t)
			before := e.ledgerFile()
			e.unrecorded()
			e.remove("b@example.com")
			if e.marks() != 1 {
				t.Fatal("the mark is not in the ledger")
			}
			lose(e, before)
			// Another mark would be written whatever was noted.
			e.g.kept = false
			e.remove("c@example.com")
			if n := e.marks(); n != 1 {
				t.Errorf("the ledger holds %d marks, want 1", n)
			}
		})
	}
}

// TestNumberCountsTheAcceptance: the line that accepts a gap is counted too.
func TestNumberCountsTheAcceptance(t *testing.T) {
	e := lastRemoval(t)
	e.stop()
	e.cut(1)
	e.start()
	if r := e.accept(); !r.Holds {
		t.Fatalf("%+v", r)
	}
	if got, want := e.number(), e.lastLine(); got != want {
		t.Errorf("the number is %d, want %d", got, want)
	}
}

// rebuilt is a host rebuilt with the old host's backup and ledger, whose
// gateway had started once before. stopAt stops the answer as the generation
// is about to move.
func rebuilt(t *testing.T, backup string, ledger []byte, stopAt bool) *env {
	t.Helper()
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.clock = e.clock.Add(24 * time.Hour)
	e.start()
	e.hour()
	e.putBack(backup)
	copyLedger(t, ledger, e.dir)
	entries := e.markedStart()
	if !stopAt {
		e.respond(entries)
		return e
	}
	gen := e.state().Gen
	writeStateFile = func(dir string, st State) error {
		if st.Gen != gen {
			return errors.New("stopped")
		}
		return writeState(dir, st)
	}
	settled := false
	writeLinesFile = func(dir, lineage string, n int64) error {
		if settled = settled || n > 0; settled {
			return errors.New("stopped")
		}
		return writeLines(dir, lineage, n)
	}
	defer func() { writeStateFile, writeLinesFile = writeState, writeLines }()
	e.g.Replay(context.Background(), entries)
	if err := e.g.Settle(context.Background(), e.clock); err == nil {
		t.Fatal("the answer did not stop")
	}
	e.st.Close()
	e.st = nil
	return e
}

// TestAnswerStoppedAfterTheDatabase: an answer that stops between the database
// and the generation file takes the lines replaced on a rebuilt host for a
// loss neither at the check nor at the next start.
func TestAnswerStoppedAfterTheDatabase(t *testing.T) {
	backup, ledger := oldHost(t, testKeyring(t), 3)
	e := rebuilt(t, backup, ledger, true)
	if r := e.inspect(); len(r.Gaps) != 0 {
		t.Errorf("before the next start: %+v", r)
	}
	if v, _ := e.start(); v.Restored {
		t.Fatalf("%+v", v)
	}
	e.wantHolds(true, "after the next start")
}

// TestLaterRestoreOnARebuiltHost: the new host's own lines, lost while the
// gateway is stopped for another restore, are a gap, whether the backup is the
// old host's or the new one's.
func TestLaterRestoreOnARebuiltHost(t *testing.T) {
	oldBackup, ledger := oldHost(t, testKeyring(t), 3)
	for _, c := range []struct {
		name string
		old  bool
		all  bool
	}{{"the old host's backup, the last line lost", true, false}, {"the new host's backup, all its lines lost", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			e := rebuilt(t, oldBackup, ledger, false)
			backup := e.backup()
			e.hour()
			e.hour()
			if c.old {
				backup = oldBackup
			}
			e.putBack(backup)
			if c.all {
				copyLedger(t, ledger, e.dir)
			} else {
				e.cut(1)
			}
			e.respond(e.markedStart())
			if r := e.inspect(); r.Holds || !r.GapOnly || len(r.Gaps) == 0 {
				t.Errorf("%+v", r)
			}
		})
	}
}

// TestLedgerLostBeforeTheFirstNumber: a ledger lost whole before the first
// start after an update from a release that kept no number is marked.
func TestLedgerLostBeforeTheFirstNumber(t *testing.T) {
	e := lastRemoval(t)
	e.stop()
	os.Remove(filepath.Join(e.dir, linesFile))
	os.Remove(ledgerPath(e.dir))
	e.start()
	if r := e.inspect(); !r.GapOnly || len(r.Gaps) != 1 || !strings.HasPrefix(r.Gaps[0], "unrecorded:") {
		t.Fatalf("%+v", r)
	}
	e.accept()
	e.wantHolds(true, "once accepted")
}
