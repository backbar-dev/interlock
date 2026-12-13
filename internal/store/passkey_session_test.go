package store

import (
	"context"
	"testing"
	"time"
)

// A session row that claims a verified passkey and names no passkey reads as
// not verified, however the row came to hold the value: the read does not
// rely on the write having refused it.
func TestSessionRowWithoutAPasskeyNeverReadsVerified(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Unix(1_800_000_000, 0)
	id, err := s.CreateSession(ctx, Session{Hash: []byte("h"), Email: "amy@example.com",
		SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET passkey_verified = 1 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	xs, err := s.ListSessions(ctx, now)
	if err != nil || len(xs) != 1 {
		t.Fatalf("sessions %v, err %v", xs, err)
	}
	if xs[0].PasskeyVerified {
		t.Fatal("a session with no passkey read as started with a verified one")
	}
}
