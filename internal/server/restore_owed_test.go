package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

func owedLine(t *testing.T, kind string, at time.Time, args ...string) string {
	t.Helper()
	b, err := json.Marshal(restoreguard.Entry{Lineage: "L", Seq: 1, Gen: 1, At: at.Unix(), Kind: kind, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (w *restoreWorld) owes() int {
	w.t.Helper()
	owed, err := w.st.OwedRemovals(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	return len(owed)
}

// TestOwedRemovalsArePaidAtAStart, and the sessions that each one's passkey,
// card or person had end with it, and no other.
func TestOwedRemovalsArePaidAtAStart(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	now := time.Now()
	fatal := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pk := func(cred string) int64 {
		id, err := w.st.CreatePasskey(ctx, store.Passkey{Email: "amy@example.com", CredentialID: []byte(cred), PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: now.Add(-time.Hour)})
		fatal(err)
		return id
	}
	card := func(hash string) int64 {
		id, err := w.st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: hash, App: staffHarnessApp, Role: "user", TokenHash: hash, Status: store.BreakGlassActive, CreatedAt: now, UpdatedAt: now})
		fatal(err)
		return id
	}
	lost, kept, gone, stays := pk("lost"), pk("kept"), card("gone"), card("stays")
	sealed, err := w.srv.secrets.Seal("JBSWY3DPEHPK3PXP")
	fatal(err)
	fatal(w.st.SetTOTPSecret(ctx, "ada@example.com", sealed))
	w.st.CreateGroupOfKind(ctx, "ward", "Ward", store.GroupKindList)
	_, err = w.st.AddGroupMembers(ctx, "ward", []string{"gail@partner.org"})
	fatal(err)
	for name, s := range map[string]store.Session{
		"lost passkey": {Email: "amy@example.com", Passkey: lost}, "kept passkey": {Email: "amy@example.com", Passkey: kept},
		"gone card": {Email: "card:1", Kind: session.KindBreakGlass, Card: gone}, "kept card": {Email: "card:2", Kind: session.KindBreakGlass, Card: stays},
		"suspended": {Email: "sue+work@example.com"}, "guest": {Email: "gail@partner.org", Kind: session.KindGuest},
		"authenticator": {Email: "ada@example.com"}, "someone else": {Email: "mo@example.com"},
	} {
		s.Hash, s.Device = []byte(name), name
		s.SignedIn, s.Renewed, s.LastSeen, s.TTL, s.Expires = now, now, now, time.Hour, now.Add(time.Hour)
		_, err := w.st.CreateSession(ctx, s)
		fatal(err)
	}
	devices := func() string {
		rows, err := w.st.ListSessions(ctx, now)
		fatal(err)
		var out []string
		for _, x := range rows {
			out = append(out, x.Device)
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}

	w.stop()
	w.start()
	if n := len(strings.Split(devices(), ", ")); n != 8 {
		t.Fatalf("a restart left %d sessions of 8: %s", n, devices())
	}
	at := now.Add(time.Second)
	fatal(w.st.SetOwedRemovals(ctx, []string{
		owedLine(t, restoreguard.KindPasskey, at, base64.RawURLEncoding.EncodeToString([]byte("lost"))),
		owedLine(t, restoreguard.KindCard, at, "gone"),
		owedLine(t, restoreguard.KindSuspend, at, "sue@example.com"),
		owedLine(t, restoreguard.KindGuest, at, "gail@partner.org", "ward"),
		owedLine(t, restoreguard.KindAuthenticator, at, "ada@example.com", restoreguard.SecretIDWith(w.srv.secrets.Open)(sealed)),
	}))
	w.stop()
	w.start()
	if n := w.owes(); n != 0 {
		t.Errorf("%d removals still owed after a start", n)
	}
	if got := devices(); got != "kept card, kept passkey, someone else" {
		t.Errorf("sessions left: %s", got)
	}
	if n := w.restoreEvents(); n != 0 {
		t.Error("the start was taken for a restore, which ends every session")
	}
}

// TestOwedRemovalsArePaidEachMinute while the gateway runs.
func TestOwedRemovalsArePaidEachMinute(t *testing.T) {
	was := restoreWatchEvery
	restoreWatchEvery = 10 * time.Millisecond
	t.Cleanup(func() { restoreWatchEvery = was })
	w := newRestoreWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.srv.StartRestoreWatch(ctx, w.g, func() { t.Error("the gateway stopped") })
	if err := w.st.SetOwedRemovals(ctx, []string{owedLine(t, restoreguard.KindSuspend, time.Now(), "sue@example.com")}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return w.owes() == 0 })
	if held, err := w.st.ListSuspended(ctx); err != nil || len(held) != 1 {
		t.Errorf("suspended: %v, %v", held, err)
	}
}

type fullDisk struct{ *store.SQLite }

func (fullDisk) SetOwedRemovals(context.Context, []string) error { return errors.New("disk full") }

type noQueue struct{ store.Store }

func (noQueue) QueueRestoreNotices(context.Context, []store.RestoreNotice, time.Time) error {
	return errors.New("disk full")
}

// TestAnAnswerNotSavedIsGivenAgain: a gateway that cannot keep the removals
// it owes, or the emails, does not serve, and its next start answers the
// restore from the beginning.
func TestAnAnswerNotSavedIsGivenAgain(t *testing.T) {
	for name, fail := range map[string]func(*restoreWorld){
		"the owed removals": func(w *restoreWorld) {
			w.db = func(s *store.SQLite) restoreguard.DB { return fullDisk{s} }
		},
		"the emails": func(w *restoreWorld) {
			w.wire = func(s *Server) { s.store = noQueue{s.store} }
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRestoreWorld(t)
			path := w.backup()
			w.stop()
			w.st.Close()
			w.putBack(path)
			fail(w)
			if err := w.tryStart(); err == nil {
				t.Fatal("the gateway served")
			}
			if row, _, err := w.st.RestoreGuard(context.Background()); err != nil || !row.RestoredAt.IsZero() {
				t.Errorf("the restore was settled: %+v, %v", row, err)
			}
			w.st.Close()
			w.db, w.wire = nil, nil
			d := &downSender{}
			w.wire = func(s *Server) { s.sender = d }
			w.start()
			waitFor(t, func() bool { _, sent := d.counts(); return sent == len(w.cfg.AdminEmails) })
			if row, _, _ := w.st.RestoreGuard(context.Background()); row.RestoredAt.IsZero() {
				t.Error("the next start did not answer the restore")
			}
		})
	}
}
