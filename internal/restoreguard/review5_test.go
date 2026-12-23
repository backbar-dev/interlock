package restoreguard

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/store"
)

func (e *env) ledgerFile() []byte {
	e.t.Helper()
	data, err := os.ReadFile(ledgerPath(e.dir))
	if err != nil {
		e.t.Fatal(err)
	}
	return data
}

func (e *env) minutes(n int) {
	e.t.Helper()
	for range n {
		e.clock = e.clock.Add(time.Minute)
		if _, err := e.g.Tick(context.Background()); err != nil {
			e.t.Fatal(err)
		}
	}
}

// TestCheckReadsEveryLineage: after a restore on a new server the check
// covers the old server's lines as well as the new server's, whatever has
// happened to them, and through a restart's pruning.
func TestCheckReadsEveryLineage(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	old := t.TempDir()
	copyLedger(t, ledger, old)
	lines := bytes.SplitAfter(bytes.TrimSpace(ledger), []byte("\n"))
	n := len(lines)
	raw, _, _ := readLedger(old)
	opened, _ := openEntries(raw, kr.Open)
	mark := 1 + slices.IndexFunc(opened[1:], func(e Entry) bool { return e.Kind == KindCheckpoint })
	if mark == 0 {
		t.Fatal("no checkpoint after the first line")
	}
	join := func(parts ...[][]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, bytes.Join(p, nil)...)
		}
		return b
	}
	for _, c := range []struct {
		name string
		seen []byte
		want bool
	}{
		{"the whole record", ledger, true},
		{"a line missing", join(lines[:n-3], lines[n-2:]), false},
		{"a line missing that records no removal", join(lines[:mark], lines[mark+1:]), false},
		{"a line damaged", join(lines[:n-3], [][]byte{[]byte("{damaged\n")}, lines[n-2:]), false},
		{"the last line damaged", join(lines[:n-1], [][]byte{[]byte("{damaged\n")}), false},
		{"the last line cut short", append(join(lines[:n-1]), lines[n-1][:40]...), false},
		{"the first lines missing", join(lines[3:]), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The new server's gateway has started once, so the database takes
			// that lineage when the restore is settled.
			e := newEnv(t)
			e.kr = kr
			e.clock = time.Unix(raw[len(raw)-1].At, 0).Add(time.Hour)
			e.start()
			e.putBack(backup)
			copyLedger(t, c.seen, e.dir)
			e.respond(e.markedStart())
			if row, _, _ := e.st.RestoreGuard(context.Background()); row.Lineage == raw[0].Lineage {
				t.Fatal("the database kept the old server's lineage")
			}
			e.g.Prune()
			e.wantHolds(c.want, "after the answer")
			e.minutes(5)
			for range 2 {
				e.stop()
				e.start()
				e.g.Prune()
			}
			e.wantHolds(c.want, "after two restarts")
		})
	}
}

// TestMissingStartIsPartial: a record whose first line is newer than the
// backup reaches no further than the backup.
func TestMissingStartIsPartial(t *testing.T) {
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 3)
	lines := bytes.SplitAfter(ledger, []byte("\n"))
	e, _ := rebuild(t, kr, backup, ledger)
	copyLedger(t, bytes.Join(lines[3:], nil), e.dir)
	st := e.st
	v, entries, err := e.g.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	row, _, _ := st.RestoreGuard(context.Background())
	if !v.Known || !v.Partial || !v.ReachesTo.Equal(row.At) || UpTo(entries, v) != 0 || len(entries) == 0 || e.g.whole {
		t.Errorf("verdict %+v, %d entries, %d counted, whole %v", v, len(entries), UpTo(entries, v), e.g.whole)
	}
}

// TestLacksStart: numbers above 1 are no loss when the first line held is
// older than the backup.
func TestLacksStart(t *testing.T) {
	now := time.Now()
	s := func(seq, gen int64, age time.Duration) span {
		return spanOf([]Entry{{Lineage: "L", Seq: seq, Gen: gen, At: now.Add(-age).Unix(), Kind: KindGroup}}, nil, "L")
	}
	for _, c := range []struct {
		name  string
		s     span
		lacks bool
		lost  bool
	}{
		{"the first line", s(1, 9, 0), false, false},
		{"older than the backup", s(4, 4, ledgerKeep+time.Hour), false, false},
		{"at the backup's generation", s(4, 5, ledgerKeep+time.Hour), true, false},
		{"newer than the backup, and young", s(4, 9, time.Hour), true, true},
		{"older than the backup, and young", s(4, 4, time.Hour), false, true},
		{"nothing", span{}, false, false},
	} {
		if got, lost := c.s.lacksStart(5), c.s.lostStart(now); got != c.lacks || lost != c.lost {
			t.Errorf("%s: lacks %v, lost %v", c.name, got, lost)
		}
	}
}

// TestPruneLeavesNoGap: what pruning leaves is never taken for a loss, with
// dates out of order and a lineage that has ended.
func TestPruneLeavesNoGap(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	day := 24 * time.Hour
	add := func(l string, seq int64, age time.Duration) {
		if err := appendLedger(dir, Entry{Lineage: l, Seq: seq, Gen: seq, At: now.Add(-age).Unix(), Kind: KindGroup, Args: []string{"g"}}); err != nil {
			t.Fatal(err)
		}
	}
	add("gone", 1, 500*day)
	add("L", 1, 420*day)
	add("L", 2, 410*day)
	add("L", 3, 300*day)
	add("L", 4, 405*day)
	add("M", 1, 200*day)
	add("L", 5, 100*day)
	if err := pruneLedger(dir, now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := readLedger(dir)
	var have []string
	for _, e := range got {
		have = append(have, fmt.Sprint(e.Lineage, e.Seq))
	}
	if s := strings.Join(have, " "); s != "L2 L3 L4 M1 L5" {
		t.Errorf("kept %s", s)
	}
	for _, l := range lineagesOf(got) {
		if s := spanOf(got, got, l); s.gap || s.lostStart(now) {
			t.Errorf("%s: %+v", l, s)
		}
	}
	before, _ := os.Stat(ledgerPath(dir))
	if err := pruneLedger(dir, now); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(ledgerPath(dir)); !os.SameFile(before, after) {
		t.Error("the file was written again with nothing to drop")
	}
}

// TestAppendStartsALine: a line is never joined to one that did not end.
func TestAppendStartsALine(t *testing.T) {
	dir := t.TempDir()
	copyLedger(t, []byte(`{"l":"L","n":1`), dir)
	for i := range int64(2) {
		if err := appendLedger(dir, Entry{Lineage: "L", Seq: 2 + i, Kind: KindGroup, Args: []string{"g"}}); err != nil {
			t.Fatal(err)
		}
	}
	if got, bad, _ := readLedger(dir); len(got) != 2 || bad != 1 {
		t.Errorf("%d entries, %d unreadable", len(got), bad)
	}
}

// TestInterruptedAppendIsDropped: a gateway stopped in the middle of writing
// a line made no removal, so its next start drops the part, and the check
// holds. A whole line without its end is kept.
func TestInterruptedAppendIsDropped(t *testing.T) {
	e := newEnv(t)
	e.kr = testKeyring(t)
	e.start()
	if err := e.g.Wrap(e.st).DeleteGroup(context.Background(), "ward"); err != nil {
		t.Fatal(err)
	}
	e.stop()
	whole := bytes.TrimSpace(e.ledgerFile())
	copyLedger(t, append(append([]byte{}, whole...), "\n{\"l\":\"x"...), e.dir)
	e.start()
	e.wantHolds(true, "after an interrupted append")
	e.stop()
	copyLedger(t, bytes.TrimSpace(e.ledgerFile()), e.dir)
	n := len(bytes.Split(e.ledgerFile(), []byte("\n")))
	e.start()
	e.wantHolds(true, "after a last line without its end")
	if got := len(bytes.Split(bytes.TrimSpace(e.ledgerFile()), []byte("\n"))); got != n+1 {
		t.Errorf("%d lines, want the %d and a checkpoint", got, n)
	}
}

// TestUnreadableLineKeepsTheGeneration: one line that cannot be read, with no
// number missing, is enough to keep the generation from moving past the
// record.
func TestUnreadableLineKeepsTheGeneration(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, ledger := oldHost(t, kr, 5)
	e, entries := rebuild(t, kr, backup, append([]byte("{damaged\n"), ledger...))
	from, _, _ := e.st.RestoreGuard(ctx)
	e.respond(entries)
	if to, _, _ := e.st.RestoreGuard(ctx); to.Gen != from.Gen+1 {
		t.Errorf("settled at %d from %d", to.Gen, from.Gen)
	}
}

// TestOwedRemovalSparesWhatWasGivenAgain: an owed removal takes away only
// what the database still holds from before it.
func TestOwedRemovalSparesWhatWasGivenAgain(t *testing.T) {
	ctx := context.Background()
	const who = "gail@partner.org"
	e := newEnv(t)
	e.start()
	at := e.clock.Add(-time.Hour)
	old, again := at.Add(-time.Hour), at.Add(time.Minute)
	for _, g := range []string{"kept", "old", "ward"} {
		if err := e.st.CreateGroupOfKind(ctx, g, g, store.GroupKindList); err != nil {
			t.Fatal(err)
		}
	}
	db := openRaw(t, e.dbPath)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	member := func(list, who string, at time.Time) {
		t.Helper()
		if _, err := e.st.AddGroupMembers(ctx, list, []string{who}); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE group_members SET created_at = ? WHERE group_name = ? AND email = ?`, at.Unix(), list, who)
	}
	member("ward", "old@example.com", old)
	member("ward", "again@example.com", again)
	member("old", who, old)
	member("kept", who, again)
	pk := func(cred string, at time.Time) int64 {
		id, err := e.st.CreatePasskey(ctx, store.Passkey{Email: who, CredentialID: []byte(cred), PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	oldKey, _ := pk("old", old), pk("again", again)
	role := store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "again@example.com", How: store.AssignedByAdmin, CreatedAt: again}
	if err := e.st.ApplyRoleChanges(ctx, []store.RoleAssignment{role}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RecordAdminEvent(ctx, store.AdminEvent{Actor: "a", Action: store.AdminActionAccessRestore, Target: "back@example.com", CreatedAt: again}); err != nil {
		t.Fatal(err)
	}
	var owed []string
	for i, x := range []Entry{
		{Kind: KindSync, Args: []string{"ward", "old@example.com", "again@example.com"}},
		{Kind: KindGuest, Args: []string{who, "old", "kept"}},
		{Kind: KindRole, Args: []string{"clinic", "user", store.AssignPerson, "again@example.com"}},
		{Kind: KindSuspend, Args: []string{"back@example.com"}},
	} {
		x.Lineage, x.Seq, x.Gen, x.At = "L", int64(i+1), 1, at.Unix()
		b, _ := json.Marshal(x)
		owed = append(owed, string(b))
	}
	if err := e.st.SetOwedRemovals(ctx, owed); err != nil {
		t.Fatal(err)
	}
	var paid []Owed
	made, err := e.g.RetryOwed(ctx, func(o Owed, remove func() error) error {
		paid = append(paid, o)
		return remove()
	})
	if err != nil || len(made) != 2 || made[0].Kind != KindSync || made[1].Kind != KindGuest {
		t.Fatalf("made %+v, %v", made, err)
	}
	if len(paid[1].Passkeys) != 1 || paid[1].Passkeys[0] != oldKey {
		t.Errorf("the guest's passkeys: %+v, want %d", paid[1], oldKey)
	}
	var left []string
	rows, err := db.Query(`SELECT group_name || ' ' || email FROM group_members UNION ALL SELECT 'passkey ' || CAST(credential_id AS TEXT) FROM passkeys
		UNION ALL SELECT 'role ' || ref FROM role_assignments UNION ALL SELECT 'suspended ' || email FROM suspensions UNION ALL SELECT 'owed ' || entry FROM restore_owed ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		left = append(left, s)
	}
	want := "kept gail@partner.org, passkey again, role again@example.com, ward again@example.com"
	if got := strings.Join(left, ", "); got != want {
		t.Errorf("left:\n%s\nwant:\n%s", got, want)
	}
}

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
