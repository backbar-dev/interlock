package store

// Independent review of the verified-passkey storage
// (design-docs/proposals/verified-passkeys.md, "What holds" 1, 2, 5, 6, 9, 10).

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

var pkrNow = time.Unix(1_800_000_000, 0)

func pkrPasskey(email, cred string) Passkey {
	return Passkey{Email: email, CredentialID: []byte(cred), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h-" + cred), Label: "x", CreatedAt: pkrNow}
}

func pkrSaveCode(t *testing.T, s *SQLite, email, hash string, ttl time.Duration) {
	t.Helper()
	if err := s.SavePasskeySetupCode(context.Background(), PasskeySetupCode{Email: email, CodeHash: hash, CreatedBy: "admin@example.com", CreatedAt: pkrNow, ExpiresAt: pkrNow.Add(ttl)}); err != nil {
		t.Fatal(err)
	}
}

func pkrVerifiedCount(t *testing.T, s *SQLite) (all, verified int) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(verified), 0) FROM passkeys`).Scan(&all, &verified); err != nil {
		t.Fatal(err)
	}
	return all, verified
}

// 1. CreatePasskey never stores a verified passkey, and stores nothing when asked to.
func TestPkReviewCreatePasskeyRefusesVerified(t *testing.T) {
	s := newTestStore(t)
	p := pkrPasskey("amy@example.com", "c1")
	p.Verified = true
	if _, err := s.CreatePasskey(context.Background(), p); err == nil {
		t.Fatal("CreatePasskey accepted a verified passkey")
	}
	if all, _ := pkrVerifiedCount(t, s); all != 0 {
		t.Fatalf("a refused CreatePasskey stored %d rows", all)
	}
}

// 2. The code is the current, unexpired code of the passkey's own address.
func TestPkReviewVerifiedNeedsTheOwnCurrentCode(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		setup func(s *SQLite)
		p     Passkey
		hash  string
		now   time.Time
	}{
		{"no code at all", func(s *SQLite) {}, pkrPasskey("amy@example.com", "c"), "h-amy", pkrNow},
		{"empty hash matches nothing", func(s *SQLite) { pkrSaveCode(t, s, "amy@example.com", "", time.Hour) }, pkrPasskey("amy@example.com", "c"), "", pkrNow},
		{"another person's code", func(s *SQLite) { pkrSaveCode(t, s, "bob@example.com", "h-bob", time.Hour) }, pkrPasskey("amy@example.com", "c"), "h-bob", pkrNow},
		{"expired at the second", func(s *SQLite) { pkrSaveCode(t, s, "amy@example.com", "h-amy", time.Hour) }, pkrPasskey("amy@example.com", "c"), "h-amy", pkrNow.Add(time.Hour)},
		{"replaced by a newer code", func(s *SQLite) {
			pkrSaveCode(t, s, "amy@example.com", "h-old", time.Hour)
			pkrSaveCode(t, s, "amy@example.com", "h-new", time.Hour)
		}, pkrPasskey("amy@example.com", "c"), "h-old", pkrNow},
		{"withdrawn", func(s *SQLite) {
			pkrSaveCode(t, s, "amy@example.com", "h-amy", time.Hour)
			if err := s.DeletePasskeySetupCode(ctx, "amy@example.com"); err != nil {
				t.Fatal(err)
			}
		}, pkrPasskey("amy@example.com", "c"), "h-amy", pkrNow},
		{"case of the address differs", func(s *SQLite) { pkrSaveCode(t, s, "Amy@Example.com", "h-amy", time.Hour) }, pkrPasskey("amy@example.com", "c"), "h-amy", pkrNow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			c.setup(s)
			if _, err := s.CreateVerifiedPasskey(ctx, c.p, c.hash, c.now); !errors.Is(err, ErrPasskeySetupCodeGone) {
				t.Fatalf("err = %v, want ErrPasskeySetupCodeGone", err)
			}
			if all, _ := pkrVerifiedCount(t, s); all != 0 {
				t.Fatalf("a refused CreateVerifiedPasskey stored %d passkeys", all)
			}
		})
	}
}

// 2. One code, one passkey: spent on use, also when the passkey insert fails
// (the code then survives, since nothing was stored), and under a race.
func TestPkReviewOneCodeOnePasskey(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	pkrSaveCode(t, s, "amy@example.com", "h", time.Hour)
	if _, err := s.CreateVerifiedPasskey(ctx, pkrPasskey("amy@example.com", "c1"), "h", pkrNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateVerifiedPasskey(ctx, pkrPasskey("amy@example.com", "c2"), "h", pkrNow); !errors.Is(err, ErrPasskeySetupCodeGone) {
		t.Fatalf("a spent code was used again: %v", err)
	}
	if _, ok, _ := s.GetPasskeySetupCode(ctx, "amy@example.com"); ok {
		t.Error("the spent code is still stored")
	}
	all, v := pkrVerifiedCount(t, s)
	if all != 1 || v != 1 {
		t.Fatalf("passkeys %d verified %d, want 1 and 1", all, v)
	}

	// A failed insert (a duplicate credential) rolls back the spend.
	pkrSaveCode(t, s, "amy@example.com", "h2", time.Hour)
	if _, err := s.CreateVerifiedPasskey(ctx, pkrPasskey("amy@example.com", "c1"), "h2", pkrNow); err == nil {
		t.Fatal("a duplicate credential was stored")
	}
	if _, ok, _ := s.GetPasskeySetupCode(ctx, "amy@example.com"); !ok {
		t.Error("a code was spent by a passkey that was not stored")
	}
}

func TestPkReviewConcurrentRegistrationsSpendTheCodeOnce(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	pkrSaveCode(t, s, "amy@example.com", "h", time.Hour)
	const n = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.CreateVerifiedPasskey(ctx, pkrPasskey("amy@example.com", fmt.Sprintf("c%d", i)), "h", pkrNow); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	all, v := pkrVerifiedCount(t, s)
	if ok != 1 || all != 1 || v != 1 {
		t.Fatalf("%d concurrent registrations with one code: %d succeeded, %d stored, %d verified; want exactly one", n, ok, all, v)
	}
}

// 5. The session's mark: never without a passkey, and no renewal changes it.
func TestPkReviewSessionMarkComesOnlyFromCreation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	mk := func(hash string, pk int64, verified bool) int64 {
		id, err := s.CreateSession(ctx, Session{Hash: []byte(hash), Email: "amy@example.com", Passkey: pk, PasskeyVerified: verified,
			SignedIn: pkrNow, Renewed: pkrNow, TTL: time.Hour, Expires: pkrNow.Add(time.Hour), LastSeen: pkrNow})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	noPK := mk("a", 0, true)
	plain := mk("b", 7, false)
	marked := mk("c", 8, true)
	get := func(id int64) Session {
		list, err := s.ListSessions(ctx, pkrNow)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.ID == id {
				return x
			}
		}
		t.Fatalf("session %d not listed", id)
		return Session{}
	}
	if get(noPK).PasskeyVerified {
		t.Error("a session with no passkey reads as verified")
	}
	var raw int
	if err := s.db.QueryRow(`SELECT passkey_verified FROM sessions WHERE id = ?`, noPK).Scan(&raw); err != nil || raw != 0 {
		t.Errorf("the row of a session with no passkey stores passkey_verified=%d (%v)", raw, err)
	}
	for _, id := range []int64{plain, marked} {
		before := get(id)
		next := before
		next.PasskeyVerified = !before.PasskeyVerified
		next.Renewed = pkrNow.Add(time.Minute)
		if err := s.UpdateSession(ctx, next); err != nil {
			t.Fatal(err)
		}
		if err := s.TouchSession(ctx, id, pkrNow.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if get(id).PasskeyVerified != before.PasskeyVerified {
			t.Errorf("session %d: a renewal changed the mark from %v", id, before.PasskeyVerified)
		}
	}
}

// 6. Old data fails closed: a row written by an earlier release, whose INSERT
// names neither column, reads as not verified.
func TestPkReviewEarlierReleaseRowsReadUnverified(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO passkeys (email, credential_id, public_key, user_handle, sign_count, label, admin_grade, created_at)
		VALUES ('amy@example.com', x'01', x'02', x'03', 0, 'x', 0, ?)`, pkrNow.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions (hash, email, kind, groups, totp, step, passkey_id, card_id, signed_in_at, renewed_at, ttl, expires_at, last_seen_at, device)
		VALUES (x'aa', 'amy@example.com', '', '', 0, 0, 1, 0, ?, ?, 3600, ?, ?, '')`, pkrNow.Unix(), pkrNow.Unix(), pkrNow.Add(time.Hour).Unix(), pkrNow.Unix()); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListPasskeys(ctx, "amy@example.com")
	if err != nil || len(list) != 1 || list[0].Verified {
		t.Fatalf("an earlier release's passkey: %+v %v", list, err)
	}
	ss, err := s.ListSessions(ctx, pkrNow)
	if err != nil || len(ss) != 1 || ss[0].PasskeyVerified {
		t.Fatalf("an earlier release's session: %+v %v", ss, err)
	}
}

// 9 and 10. A restore voids every pending code; deleting an account deletes its code only.
func TestPkReviewRestoreAndDeletionVoidCodes(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	pkrSaveCode(t, s, "amy@example.com", "h1", time.Hour)
	pkrSaveCode(t, s, "bob@example.com", "h2", time.Hour)
	if _, err := s.DeleteGuestAccount(ctx, "amy@example.com", func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetPasskeySetupCode(ctx, "amy@example.com"); ok {
		t.Error("a deleted account's setup code survived")
	}
	if _, ok, _ := s.GetPasskeySetupCode(ctx, "bob@example.com"); !ok {
		t.Error("deleting one account removed another's setup code")
	}
	v, err := s.VoidOutstanding(ctx, pkrNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetPasskeySetupCode(ctx, "bob@example.com"); ok {
		t.Error("a restore left a passkey setup code usable")
	}
	if v.SetupCodes < 1 {
		t.Errorf("VoidOutstanding counted %d setup codes", v.SetupCodes)
	}
	if _, err := s.CreateVerifiedPasskey(ctx, pkrPasskey("bob@example.com", "c"), "h2", pkrNow); !errors.Is(err, ErrPasskeySetupCodeGone) {
		t.Errorf("a voided code still makes a verified passkey: %v", err)
	}
}
