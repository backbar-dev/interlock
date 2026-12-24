package restoreguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

func (e *env) accept() Report {
	e.t.Helper()
	r, err := e.g.AcceptGap(context.Background(), e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// TestDamagedLineIsPrunedInItsTurn: with a checkpoint written every hour, a
// line that cannot be read goes with the next line that can, and no sooner.
func TestDamagedLineIsPrunedInItsTurn(t *testing.T) {
	dir, start := t.TempDir(), time.Now()
	var b bytes.Buffer
	for h := range 410 * 24 {
		e := Entry{Lineage: "L", Seq: int64(h + 1), Gen: int64(h + 1), At: start.Add(time.Duration(h) * time.Hour).Unix(), Kind: KindCheckpoint}
		if h == 5 {
			b.WriteString("{damaged\n")
			continue
		}
		b.WriteString(OwedLine(e) + "\n")
	}
	copyLedger(t, b.Bytes(), dir)
	for _, c := range []struct {
		hours int
		bad   int
	}{{0, 1}, {5, 1}, {6, 1}, {7, 0}, {100, 0}} {
		now := start.Add(ledgerKeep + time.Duration(c.hours)*time.Hour + time.Minute)
		if err := pruneLedger(dir, now); err != nil {
			t.Fatal(err)
		}
		got, bad, _ := readLedger(dir)
		if s := spanOf(got, got, "L", 0); bad != c.bad || (bad == 0 && s.gap) || s.lostStart(now) {
			t.Errorf("%d hours past: %d unreadable, want %d; %+v", c.hours, bad, c.bad, s)
		}
	}
}

// TestAcceptGap: accepting a gap passes the check from then on, through a
// restart, and names the day; any later gap fails the check again.
func TestAcceptGap(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 5)
	lines := strings.SplitAfter(strings.TrimSpace(string(ledger)), "\n")
	n := len(lines)
	join := func(parts ...[]string) string { return strings.Join(slices.Concat(parts...), "") + "\n" }
	forged := strings.Replace(lines[4], `"s":"`, `"s":"x`, 1)
	for _, c := range []struct{ name, seen string }{
		{"a line missing", join(lines[:3], lines[4:])},
		{"the first lines missing", join(lines[3:])},
		{"a line damaged", join(lines[:3], []string{"{damaged\n"}, lines[4:])},
		{"a line that does not open", join(lines[:4], []string{forged}, lines[5:])},
		{"the last line cut short", join(lines[:n-1], []string{lines[n-1][:30]})},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, entries := rebuild(t, kr, backup, []byte(c.seen))
			if r := e.accept(); !r.Pending || r.Holds || !slices.Contains(r.Lines, MsgAcceptPending) || bytes.Contains(e.ledgerFile(), []byte("\n\n")) || len(e.ledgerFile()) != len(c.seen) {
				t.Fatalf("before the answer: %+v", r)
			}
			e.respond(entries)
			if r := e.inspect(); r.Holds || !r.GapOnly {
				t.Fatalf("before the gap is accepted: %+v", r)
			}
			e.clock = e.clock.Add(time.Minute)
			day := e.clock
			r := e.accept()
			if !strings.HasPrefix(r.Lines[0], "You have accepted that ") || !strings.HasPrefix(r.Lines[1], "The gateway wrote the ") {
				t.Errorf("it does not say what was accepted: %q", r.Lines)
			}
			if want := strings.Replace(MsgCheckAccepted, "%s", stamp(day), 1); !r.Holds || r.GapOnly || !slices.Contains(r.Lines, want) {
				t.Fatalf("once accepted: %+v", r)
			}
			before := e.ledgerFile()
			if r := e.accept(); !r.Holds || !slices.Contains(r.Lines, MsgAcceptNothing) || !bytes.Equal(before, e.ledgerFile()) {
				t.Errorf("accepted twice: %+v", r)
			}
			e.minutes(120)
			e.stop()
			e.start()
			e.g.Prune()
			e.wantHolds(true, "after a restart")
			now := strings.SplitAfter(string(e.ledgerFile()), "\n")
			for name, seen := range map[string]string{
				"a further line missing": strings.Join(now[:len(now)-4], "") + strings.Join(now[len(now)-3:], ""),
				"a line damaged":         strings.Join(now[:len(now)-3], "") + "{other\n" + strings.Join(now[len(now)-3:], ""),
			} {
				copyLedger(t, []byte(seen), e.dir)
				if r := e.inspect(); r.Holds || !r.GapOnly || len(r.Gaps) != 1 {
					t.Errorf("%s: %+v", name, r)
				}
			}
		})
	}
}

// TestAcceptedGapsAreNamed: each gap is told with the times of the lines on
// either side of it.
func TestAcceptedGapsAreNamed(t *testing.T) {
	e := newEnv(t)
	line := func(seq, hour int64, kind string, args ...string) string {
		return OwedLine(Entry{Lineage: "L", Seq: seq, Gen: seq, At: time.Date(2026, 12, 1, int(hour), 0, 0, 0, time.UTC).Unix(), Kind: kind, Args: args}) + "\n"
	}
	copyLedger(t, []byte(line(2, 2, KindCheckpoint)+line(5, 5, KindCheckpoint)+"{damaged\n"+line(6, 6, KindUnrecorded, "1796083200", "9")+
		line(7, 7, KindCheckpoint)+line(9, 9, KindCheckpoint)+"{the last\n"), e.dir)
	raw, opened, gaps, err := readRecord(e.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := spanOf(opened, raw, "L", 0)
	gaps = append(append(gaps, s.missing...), missingLines("L", 1, 1, 0, s.first.At))
	gaps = append(gaps, unrecordedMarks(opened, State{IncSince: 1796083200, IncGen: 11})...)
	var got []string
	for _, g := range gaps {
		got = append(got, strings.Join(g.lines(), " "))
	}
	want := []string{
		"You have accepted that a line of the record of removals cannot be read. The gateway wrote the last line before that gap at 2026-12-01 05:00 UTC and the first line after it at 2026-12-01 06:00 UTC.",
		"You have accepted that a line of the record of removals cannot be read. The gateway wrote the last line before that gap at 2026-12-01 09:00 UTC, and no line follows it.",
		"You have accepted that lines 3 to 4 of the record of removals are missing. The gateway wrote the last line before that gap at 2026-12-01 02:00 UTC and the first line after it at 2026-12-01 05:00 UTC.",
		"You have accepted that line 8 of the record of removals is missing. The gateway wrote the last line before that gap at 2026-12-01 07:00 UTC and the first line after it at 2026-12-01 09:00 UTC.",
		"You have accepted that line 1 of the record of removals is missing. The gateway wrote the first line after that gap at 2026-12-01 02:00 UTC, and no line precedes it.",
		"You have accepted that the record of removals may lack a removal made since 2026-12-01 00:00 UTC. The gateway wrote the last line before that gap at 2026-12-01 05:00 UTC and the first line after it at 2026-12-01 06:00 UTC.",
		"You have accepted that the record of removals may lack a removal made since 2026-12-01 00:00 UTC. The gateway wrote the last line before that gap at 2026-12-01 09:00 UTC, and no line follows it.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// TestGapAndRestore: a removal that the record lost comes back with a backup
// from before it, so the check asks again whatever was accepted since, on the
// same server, on a new one and on the one after that. Only a backup from
// after the acceptance keeps it.
func TestGapAndRestore(t *testing.T) {
	ctx := context.Background()
	const who = "ada@example.com"
	last := func(e *env, change func(lines []string) string) {
		copyLedger(e.t, []byte(change(strings.SplitAfter(strings.TrimSuffix(string(e.ledgerFile()), "\n"), "\n"))), e.dir)
	}
	gaps := map[string]func(e *env, remove func()){
		"a line missing": func(e *env, remove func()) {
			remove()
			last(e, func(l []string) string { return strings.Join(l[:len(l)-1], "") })
		},
		"a line damaged": func(e *env, remove func()) {
			remove()
			last(e, func(l []string) string { return strings.Join(l[:len(l)-1], "") + "{damaged\n" })
		},
		"a line cut short": func(e *env, remove func()) {
			remove()
			last(e, func(l []string) string { return strings.Join(l[:len(l)-1], "") + l[len(l)-1][:20] })
		},
		"a removal unwritten": func(e *env, remove func()) {
			seal := e.g.seal
			e.g.seal = func(string) (string, error) { return "", errors.New("refused") }
			remove()
			e.g.seal = seal
		},
		"the record lost while the gateway runs": func(e *env, remove func()) {
			remove()
			os.Remove(ledgerPath(e.dir))
		},
		"the record lost while the gateway is stopped": func(e *env, remove func()) {
			remove()
			e.stop()
			os.Remove(ledgerPath(e.dir))
			e.start()
		},
	}
	for name, lose := range gaps {
		for _, accepted := range []bool{false, true} {
			for _, moved := range []bool{false, true} {
				for _, later := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s, accepted %v, new server %v, backup from after %v", name, accepted, moved, later), func(t *testing.T) {
						t.Parallel()
						e := newEnv(t)
						e.kr = testKeyring(t)
						e.start()
						if err := e.st.SetTOTPSecret(ctx, who, "sealed"); err != nil {
							t.Fatal(err)
						}
						e.hour()
						backup := e.backup()
						e.minutes(1)
						lose(e, func() {
							if err := e.g.Wrap(e.st).DeleteTOTPSecret(ctx, who); err != nil {
								t.Fatal(err)
							}
						})
						e.hour()
						if r := e.inspect(); !r.GapOnly {
							t.Fatalf("before the restore: %+v", r)
						}
						if accepted {
							if r := e.accept(); !r.Holds {
								t.Fatalf("once accepted: %+v", r)
							}
						}
						e.minutes(1)
						if later {
							backup = e.backup()
						}
						e.hour()
						want := accepted && later
						for hop := range 3 {
							ledger := e.ledgerFile()
							if moved {
								n := newEnv(t)
								n.kr, n.clock = e.kr, e.clock
								copyLedger(t, ledger, n.dir)
								e = n
							}
							e.putBack(backup)
							e.respond(e.markedStart())
							e.wantHolds(want, fmt.Sprintf("after restore %d", hop+1))
							e.hour()
							e.stop()
							e.start()
							e.g.Prune()
							e.wantHolds(want, fmt.Sprintf("after restore %d and a restart", hop+1))
						}
						if _, back, err := e.st.GetTOTPSecret(ctx, who); err != nil || back == later {
							t.Fatalf("the authenticator is back: %v %v, so this proves nothing", back, err)
						}
						if r := e.accept(); !r.Holds {
							t.Errorf("accepted for this database: %+v", r)
						}
					})
				}
			}
		}
	}
}

// TestRecordLostBeforeARestore: a restore that finds no line of the
// database's record marks the record incomplete, there and in the ledger.
func TestRecordLostBeforeARestore(t *testing.T) {
	kr := testKeyring(t)
	backup, _ := oldHost(t, kr, 2)
	e := newEnv(t)
	e.kr = kr
	e.putBack(backup)
	e.respond(e.markedStart())
	if r := e.inspect(); !r.GapOnly || len(r.Gaps) != 1 {
		t.Fatalf("after the restore: %+v", r)
	}
	n := newEnv(t)
	n.kr, n.clock = kr, e.clock.Add(time.Hour)
	copyLedger(t, e.ledgerFile(), n.dir)
	n.putBack(backup)
	n.respond(n.markedStart())
	n.wantHolds(false, "on the next server")
}

// TestMarkThatCannotBeKeptDoesNotSettle: the next start then answers again.
func TestMarkThatCannotBeKeptDoesNotSettle(t *testing.T) {
	kr := testKeyring(t)
	backup, _ := oldHost(t, kr, 2)
	e := newEnv(t)
	e.kr = kr
	e.putBack(backup)
	e.markedStart()
	e.g.db = failsToMark{e.g.db}
	if err := e.g.Settle(context.Background(), e.clock); err == nil {
		t.Fatal("it settled")
	}
	if r := e.inspect(); !r.Pending {
		t.Errorf("the restore no longer waits for its answer: %+v", r)
	}
}

type failsToMark struct{ DB }

func (failsToMark) MarkIncomplete(context.Context, time.Time, int64) error {
	return errors.New("refused")
}

// TestFirstLinesLostLater: the check finds that a server's own record has
// lost its first lines, with no restore.
func TestFirstLinesLostLater(t *testing.T) {
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	e.hour()
	e.hour()
	_, rest, _ := bytes.Cut(e.ledgerFile(), []byte("\n"))
	copyLedger(t, rest, e.dir)
	if r := e.inspect(); !r.GapOnly || len(r.Gaps) != 1 {
		t.Errorf("%+v", r)
	}
}

// TestAcceptanceMustBeInBoth: in the database alone, or in the ledger alone,
// it does not count.
func TestAcceptanceMustBeInBoth(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 2)
	e, entries := rebuild(t, kr, backup, append([]byte("{damaged\n"), ledger...))
	e.respond(entries)
	before := e.ledgerFile()
	if err := e.st.AcceptGaps(ctx, e.inspect().Gaps, e.clock); err != nil {
		t.Fatal(err)
	}
	e.wantHolds(false, "in the database alone")
	e.accept()
	e.wantHolds(true, "in both")
	copyLedger(t, before, e.dir)
	e.wantHolds(false, "with the ledger from before")
}

// TestAcceptanceIsSealed: a line that accepts a gap counts only when the
// gateway sealed it.
func TestAcceptanceIsSealed(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 2)
	e, entries := rebuild(t, kr, backup, append([]byte("{damaged\n"), ledger...))
	e.respond(entries)
	if err := appendLedger(e.dir, Entry{Lineage: "x", Seq: 1, Kind: KindAccepted, Args: e.inspect().Gaps}); err != nil {
		t.Fatal(err)
	}
	if r := e.inspect(); r.Holds || len(r.Gaps) != 2 {
		t.Errorf("%+v", r)
	}
}

// TestAcceptedGapHidesNoRemoval: with the gap accepted, a recorded removal
// that does not hold still fails the check, with the code of a failure.
func TestAcceptedGapHidesNoRemoval(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	e, entries := rebuild(t, kr, backup, append([]byte("{damaged\n"), ledger...))
	e.respond(entries)
	if err := e.st.SetOwedRemovals(ctx, []string{"not a removal"}); err != nil {
		t.Fatal(err)
	}
	if r := e.inspect(); r.GapOnly || r.Holds {
		t.Errorf("a gap and a removal owed: %+v", r)
	}
	if r := e.accept(); r.GapOnly || r.Holds || len(r.Gaps) != 0 {
		t.Errorf("once the gap is accepted: %+v", r)
	}
}

// hour is the first check after an hour, which writes a checkpoint.
func (e *env) hour() {
	e.t.Helper()
	e.clock = e.clock.Add(time.Hour)
	e.minutes(1)
}

// unrecorded makes one removal while the ledger refuses to be written.
func (e *env) unrecorded() {
	e.t.Helper()
	seal := e.g.seal
	e.g.seal = func(string) (string, error) { return "", errors.New("refused") }
	if err := e.g.Wrap(e.st).RemoveGroupMember(context.Background(), "ward", "a@example.com"); err != nil {
		e.t.Fatal(err)
	}
	e.g.seal = seal
}

// TestUnrecordedRemovalFailsTheCheckUntilAccepted, whatever generation the
// database reaches, and on the server a restore moves it to; one made after
// the acceptance fails it again, there too.
func TestUnrecordedRemovalFailsTheCheckUntilAccepted(t *testing.T) {
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	if err := e.st.CreateGroupOfKind(context.Background(), "ward", "ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	e.minutes(50)
	e.unrecorded()
	e.minutes(30)
	e.wantHolds(false, "after half an hour")
	backup := e.backup()
	e.minutes(5)
	e.putBack(backup)
	e.respond(e.markedStart())
	e.minutes(5)
	if r := e.inspect(); r.Holds || !r.GapOnly {
		t.Fatalf("after a restore: %+v", r)
	}
	if r := e.accept(); !r.Holds {
		t.Fatalf("once accepted: %+v", r)
	}
	e.unrecorded()
	e.wantHolds(false, "after another")
	e.accept()
	e.wantHolds(true, "once that is accepted")

	// A new server, whose generations begin again.
	backup, ledger := e.backup(), e.ledgerFile()
	n := newEnv(t)
	n.kr, n.clock = e.kr, e.clock
	n.start()
	n.putBack(backup)
	copyLedger(t, ledger, n.dir)
	n.respond(n.markedStart())
	n.wantHolds(true, "on a new server")
	n.unrecorded()
	n.wantHolds(false, "after one more, on the new server")
}

// TestNextMarkIsANewOne: on a new server whose database has an earlier mark
// than its ledger, a further unrecorded removal is not taken for one that was
// accepted.
func TestNextMarkIsANewOne(t *testing.T) {
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	if err := e.st.CreateGroupOfKind(context.Background(), "ward", "ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	e.unrecorded()
	backup := e.backup()
	e.unrecorded()
	e.unrecorded()
	e.hour()
	n := newEnv(t)
	n.kr, n.clock = e.kr, e.clock
	copyLedger(t, e.ledgerFile(), n.dir)
	n.putBack(backup)
	n.respond(n.markedStart())
	n.accept()
	n.wantHolds(true, "once accepted")
	n.unrecorded()
	n.wantHolds(false, "after one more")
}

// TestAcceptedMarkIsForgottenInTime: the mark goes before the line that
// accepts it is pruned, so the check does not begin to fail again.
func TestAcceptedMarkIsForgottenInTime(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.clock = e.clock.Add(-ledgerKeep - 48*time.Hour)
	e.start()
	if err := e.st.CreateGroupOfKind(ctx, "ward", "ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	e.unrecorded()
	e.accept()
	e.minutes(61)
	restart := func() {
		e.stop()
		e.start()
		e.g.Prune()
	}
	e.clock = e.clock.Add(ledgerKeep - 3*time.Hour)
	restart()
	if since, _ := e.g.Incomplete(); since.IsZero() {
		t.Error("the mark went too soon")
	}
	for range 3 {
		e.clock = e.clock.Add(24 * time.Hour)
		restart()
	}
	if since, _ := e.g.Incomplete(); !since.IsZero() {
		t.Error("the mark is still there")
	}
	if es, _, _ := ReadLedger(e.dir, e.kr.Open); slices.ContainsFunc(es, func(x Entry) bool { return x.Kind == KindAccepted }) {
		t.Fatal("the acceptance was not pruned, so this proves nothing")
	}
	e.wantHolds(true, "once the acceptance is pruned")
}

// TestMarkAcceptedForAnotherDatabaseStays: the mark is forgotten only when
// its acceptance is this database's too.
func TestMarkAcceptedForAnotherDatabaseStays(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.clock = e.clock.Add(-ledgerKeep - 48*time.Hour)
	e.start()
	if err := e.st.CreateGroupOfKind(ctx, "ward", "ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	backup := e.backup()
	e.unrecorded()
	e.accept()
	e.minutes(1)
	e.putBack(backup)
	e.respond(e.markedStart())
	e.clock = e.clock.Add(ledgerKeep + 24*time.Hour)
	e.stop()
	e.start()
	e.g.Prune()
	e.wantHolds(false, "once the acceptance is pruned")
}

// TestLostLedgerFailsTheCheck: a record lost whole on its own server is not
// taken for a new one, while the gateway runs or at its next start.
func TestLostLedgerFailsTheCheck(t *testing.T) {
	for _, running := range []bool{true, false} {
		e := newEnv(t)
		e.kr = testKeyring(t)
		e.start()
		e.minutes(5)
		e.wantHolds(true, "before")
		if running {
			os.Remove(ledgerPath(e.dir))
			e.minutes(61)
		} else {
			e.stop()
			os.Remove(ledgerPath(e.dir))
			e.start()
		}
		if r := e.inspect(); !r.GapOnly {
			t.Errorf("running %v: %+v", running, r)
		}
		e.accept()
		e.minutes(61)
		e.stop()
		e.start()
		e.wantHolds(true, "once accepted")
	}
}
