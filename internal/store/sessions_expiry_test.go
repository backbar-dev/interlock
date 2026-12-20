package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func sessionAt(hash string, expires time.Time) Session {
	return Session{Hash: []byte(hash), Email: "amy@example.com", SignedIn: expires.Add(-time.Hour), Renewed: expires.Add(-time.Hour),
		TTL: time.Hour, Expires: expires, LastSeen: expires.Add(-time.Hour)}
}

// A session is live until the second it expires: at that second it is no
// longer listed. The listing
// is what the gateway loads sessions from, so a boundary that includes the
// expiry second would give a session one second more than it was granted.
func TestSessionsAreNotListedAtTheirExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	exp := time.Unix(1_800_000_000, 0)
	if _, err := s.CreateSession(ctx, sessionAt("s", exp)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		want int
	}{{exp.Add(-time.Second), 1}, {exp, 0}, {exp.Add(time.Second), 0}} {
		rows, err := s.ListSessions(ctx, c.at)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != c.want {
			t.Errorf("at expiry%+ds: %d sessions listed, want %d", c.at.Unix()-exp.Unix(), len(rows), c.want)
		}
	}
}

// A session ended twice keeps the later of the times, so a second record,
// made earlier or for a shorter life, cannot shorten the mark the browser is
// told; and the sweep of expired sessions removes a record only once the
// session it marks would have expired.
func TestEndedSessionRecordsKeepTheLaterTimesAndOutliveTheSweep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Unix(1_800_000_000, 0)
	rec := func(at, until time.Time) {
		t.Helper()
		id, err := s.CreateSession(ctx, sessionAt("h", until))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteSessions(ctx, []int64{id}, EndedSession{Hash: []byte("h"), At: at, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	rec(t0, t0.Add(30*time.Minute)) // both times must advance on the next write
	rec(t0.Add(time.Minute), t0.Add(2*time.Hour))
	rec(t0, t0.Add(time.Hour)) // earlier, and shorter
	got, err := s.ListEndedSessions(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	x, ok := got["h"]
	if !ok {
		t.Fatal("the ended session was not listed")
	}
	if !x.At.Equal(t0.Add(time.Minute)) || !x.Until.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("record = ended %v until %v, want the later of each (%v, %v)", x.At, x.Until, t0.Add(time.Minute), t0.Add(2*time.Hour))
	}
	// A sweep that runs while the session would still be live keeps the record.
	if err := s.DeleteExpiredSessions(ctx, t0.Add(90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListEndedSessions(ctx, t0.Add(90*time.Minute)); len(got) != 1 {
		t.Errorf("the sweep removed a record whose session had not yet expired: %v", got)
	}
	// And one that runs after it would have expired removes it.
	if err := s.DeleteExpiredSessions(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListEndedSessions(ctx, t0); len(got) != 0 {
		t.Errorf("the record of an expired session was kept: %v", got)
	}
}

// Force failures in SQLite itself. Neither kind may commit half an ending.
// A marker failure is distinguishable so the caller can still sign out.
func TestEndingRecordAndDeletionCommitTogether(t *testing.T) {
	for _, tc := range []struct {
		when string
		mark bool
	}{{"BEFORE DELETE ON sessions", false}, {"BEFORE INSERT ON ended_sessions WHEN NEW.hash = x'62'", true}} {
		t.Run(tc.when, func(t *testing.T) {
			s := newTestStore(t)
			ctx := t.Context()
			now := time.Unix(1800000000, 0)
			until := now.Add(time.Hour)
			id, err := s.CreateSession(ctx, sessionAt("a", until))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER interrupt_end "+tc.when+" BEGIN SELECT RAISE(ABORT, 'test'); END"); err != nil {
				t.Fatal(err)
			}
			err = s.DeleteSessions(ctx, []int64{id}, EndedSession{Hash: []byte("a"), At: now, Until: until}, EndedSession{Hash: []byte("b"), At: now, Until: until})
			if err == nil || errors.Is(err, ErrEndRecord) != tc.mark {
				t.Fatalf("wrong failure: %v", err)
			}
			if rows, err := s.ListSessions(ctx, now); err != nil || len(rows) != 1 || rows[0].ID != id {
				t.Fatalf("session lost: %v", err)
			}
			if marks, err := s.ListEndedSessions(ctx, now); err != nil || len(marks) != 0 {
				t.Fatalf("partial marks: %d, %v", len(marks), err)
			}
		})
	}
}

// Before the two writes shared a transaction a failed sign-out could
// leave an ending alongside a live cookie. Rotating that cookie must
// never turn the failed attempt into an instruction to clear saved pages.
func TestOpenDropsOnlyEndingsForLiveTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	open := func() *SQLite {
		t.Helper()
		db, err := OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	until := now.Add(time.Hour)
	db := open()
	id, err := db.CreateSession(ctx, sessionAt("old", until))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSessionAddress(ctx, SessionAddress{Hash: []byte("app"), SessionID: id, Host: "app.example.com", Created: now}, nil); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"old", "app", "ended"} {
		if _, err := db.db.ExecContext(ctx, "INSERT INTO ended_sessions (hash, ended_at, until) VALUES (?,?,?)", []byte(token), now.Unix(), until.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	if rows, err := db.ListSessions(ctx, now); err != nil || len(rows) != 1 || rows[0].ID != id {
		t.Fatal("lost live session on open")
	}
	if rows, err := db.ListSessionAddresses(ctx, now); err != nil || len(rows) != 1 || rows[0].SessionID != id {
		t.Fatal("lost live app token on open")
	}
	if _, err := db.CreateSession(ctx, sessionAt("rotated", until)); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSessions(ctx, []int64{id}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	marks, err := open().ListEndedSessions(ctx, now)
	if err != nil || len(marks) != 1 || !marks["ended"].At.Equal(now) {
		t.Fatalf("after rotation and restart got %d marks, want only the true ending: %v", len(marks), err)
	}
}
