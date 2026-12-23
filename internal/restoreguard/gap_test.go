package restoreguard

import (
	"bytes"
	"context"
	"errors"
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
		if s := spanOf(got, got, "L"); bad != c.bad || (bad == 0 && s.gap) || s.lostStart(now) {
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
