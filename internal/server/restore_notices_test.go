package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/store"
)

// downSender refuses every message while down is set, and keeps the ones it
// accepts.
type downSender struct {
	mu    sync.Mutex
	down  bool
	mute  bool // takes each message and does not say so
	stop  bool // the gateway stops in the middle of the next attempt
	tries int
	sent  []email.Message
}

func (d *downSender) Send(_ context.Context, m email.Message) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tries++
	if d.stop {
		d.stop = false
		panic("stopped")
	}
	if d.down {
		return errors.New("no route to host")
	}
	if d.mute {
		return fmt.Errorf("timed out: %w", email.ErrUnconfirmed)
	}
	d.sent = append(d.sent, m)
	return nil
}

func (d *downSender) counts() (tries, sent int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tries, len(d.sent)
}

func queueNotices(t *testing.T, srv *Server, at time.Time, to ...string) {
	t.Helper()
	var ns []store.RestoreNotice
	for _, a := range to {
		ns = append(ns, store.RestoreNotice{Address: a, Subject: restoreguard.MsgEmailSubject, Text: "text", HTML: "html"})
	}
	if err := srv.store.QueueRestoreNotices(context.Background(), ns, at); err != nil {
		t.Fatal(err)
	}
}

func held(t *testing.T, srv *Server) []store.RestoreNotice {
	t.Helper()
	ns, err := srv.store.RestoreNotices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

// TestRestoreNoticeAfterAStopInTheMiddle: an attempt is counted before it is
// made, so a gateway that stops before it knows the result does not try again
// at once when it is started.
func TestRestoreNoticeAfterAStopInTheMiddle(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	w.cfg.AdminEmails = []string{"admin@example.com"}
	mail := &downSender{stop: true}
	w.wire = func(s *Server) { s.sender = mail }
	w.stop()
	w.start()
	clock := time.Now()
	w.srv.now = func() time.Time { return clock }
	queueNotices(t, w.srv, clock, "admin@example.com")
	func() {
		defer func() { _ = recover() }()
		w.srv.sendRestoreNotices(ctx)
	}()
	if tries, sent := mail.counts(); tries != 1 || sent != 0 {
		t.Fatalf("%d attempts and %d emails before the stop", tries, sent)
	}
	w.stop()
	w.start()
	w.srv.now = func() time.Time { return clock }
	w.srv.sendRestoreNotices(ctx)
	if tries, _ := mail.counts(); tries != 1 {
		t.Fatalf("%d attempts, want none at once after the start", tries)
	}
	clock = clock.Add(2 * time.Minute)
	w.srv.sendRestoreNotices(ctx)
	if tries, sent := mail.counts(); tries != 2 || sent != 1 {
		t.Errorf("%d attempts and %d emails, want the second to be sent", tries, sent)
	}
}

// TestRestoreNoticeIsKeptUntilSent: the email about a restore outlives a
// mail server that is down and a restart, is tried at growing intervals, is
// sent once to each administrator, and is then forgotten.
func TestRestoreNoticeIsKeptUntilSent(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	w.cfg.AdminEmails = []string{"admin@example.com", "other@example.com"}
	path := w.backup()
	if err := w.g.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	down := &downSender{down: true}
	w.wire = func(s *Server) { s.sender = down }
	w.restore(path)
	waitFor(t, func() bool { ns := held(t, w.srv); return len(ns) == 2 && ns[0].Failed && ns[1].Failed })

	// A restart loses nothing, and does not try again before it is due.
	w.stop()
	w.start()
	if n := w.restoreEvents(); n != 1 {
		t.Fatalf("%d restores recorded, want 1", n)
	}
	w.srv.sendRestoreNotices(ctx)
	if tries, _ := down.counts(); tries != 2 {
		t.Fatalf("%d attempts, want the two made before the restart", tries)
	}
	start := time.Now()
	var gaps []time.Duration
	clock, last := start, start
	w.srv.now = func() time.Time { return clock }
	for range 5 * 60 {
		clock = clock.Add(time.Minute)
		before, _ := down.counts()
		w.srv.sendRestoreNotices(ctx)
		if after, _ := down.counts(); after == before+2 {
			gaps, last = append(gaps, clock.Sub(last)), clock
		} else if after != before {
			t.Fatalf("%d attempts in one round", after-before)
		}
	}
	if len(gaps) < 7 || gaps[0] > 2*time.Minute || gaps[len(gaps)-1] != time.Hour {
		t.Errorf("the waits between attempts: %v", gaps)
	}

	down.mu.Lock()
	down.down = false
	down.mu.Unlock()
	clock = clock.Add(time.Hour)
	for range 3 {
		w.srv.sendRestoreNotices(ctx)
		clock = clock.Add(time.Hour)
	}
	if _, sent := down.counts(); sent != 2 {
		t.Fatalf("%d emails sent, want one to each administrator", sent)
	}
	if down.sent[0].To == down.sent[1].To || down.sent[0].Subject != restoreguard.MsgEmailSubject ||
		!strings.Contains(down.sent[0].Text, "signed everyone out") || down.sent[0].HTML == "" {
		t.Errorf("the emails: %+v", down.sent)
	}
	if ns := held(t, w.srv); len(ns) != 0 {
		t.Errorf("%d notices still held", len(ns))
	}
}

// TestRestoreNoticeIsSentOnce, though two rounds run together and an
// address is listed twice.
func TestRestoreNoticeIsSentOnce(t *testing.T) {
	srv, _ := testServer(t)
	d := &downSender{}
	srv.sender = d
	queueNotices(t, srv, srv.now(), "admin@example.com", "admin@example.com")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); srv.sendRestoreNotices(context.Background()) }()
	}
	wg.Wait()
	if _, sent := d.counts(); sent != 1 {
		t.Errorf("%d emails sent, want 1", sent)
	}
}

// TestRestoreNoticeGoesOnlyToAnAdministrator: one queued to an address that
// has since left ADMIN_EMAILS is dropped unsent.
func TestRestoreNoticeGoesOnlyToAnAdministrator(t *testing.T) {
	srv, _ := testServer(t)
	d := &downSender{}
	srv.sender = d
	queueNotices(t, srv, srv.now(), "left@example.com")
	srv.sendRestoreNotices(context.Background())
	if tries, _ := d.counts(); tries != 0 || len(held(t, srv)) != 0 {
		t.Errorf("%d attempts and %d held, want neither", tries, len(held(t, srv)))
	}
}

// TestHomeSaysARestoreNoticeWasNotSent: from the first failure Home says so,
// the gateway stops trying after three days, Home then says that, and the
// line is gone after a month.
func TestHomeSaysARestoreNoticeWasNotSent(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	ctx := context.Background()
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	d := &downSender{down: true}
	srv.sender = d
	start := srv.now()
	queueNotices(t, srv, start, "admin@example.com")
	title := fmt.Sprintf(msgWaitRestoreTitle, "admin@example.com")
	if body := c.get("/admin/", nil).Body.String(); strings.Contains(body, title) {
		t.Error("Home reports a failure before one attempt has been made")
	}
	srv.sendRestoreNotices(ctx)
	row := homeRow(t, c.get("/admin/", nil).Body.String(), title)
	if !strings.Contains(row, fmt.Sprintf(msgWaitRestoreTrying, srv.noticeStamp(start))) || !strings.Contains(row, `href="/admin/audit"`) || !strings.Contains(row, "hm-row bad") {
		t.Errorf("the row while the gateway is trying: %s", row)
	}

	clock := start
	at := func() time.Time { return clock }
	run := func(until time.Duration) {
		for clock.Sub(start) < until {
			clock = clock.Add(10 * time.Minute)
			srv.now = at
			srv.sendRestoreNotices(ctx)
		}
		srv.now = time.Now
	}
	run(restoreNoticeFor + time.Hour)
	tries, _ := d.counts()
	if tries < 70 || tries > 85 {
		t.Errorf("%d attempts in three days", tries)
	}
	if ns := held(t, srv); len(ns) != 1 || !ns[0].Stopped {
		t.Fatalf("after three days: %+v", ns)
	}
	row = homeRow(t, c.get("/admin/", nil).Body.String(), title)
	if !strings.Contains(row, fmt.Sprintf(msgWaitRestoreStopped, srv.noticeStamp(start))) {
		t.Errorf("the row once the gateway has stopped: %s", row)
	}
	run(29 * 24 * time.Hour)
	if n, _ := d.counts(); n != tries {
		t.Errorf("%d attempts after the last", n-tries)
	}
	if len(held(t, srv)) != 1 {
		t.Error("the line went before a month was up")
	}
	run(31 * 24 * time.Hour)
	if len(held(t, srv)) != 0 {
		t.Error("the line stays for ever")
	}
}

// TestRestoredDatabaseDropsAnEarlierRestoresNotice: the answer to a restore
// replaces whatever notice the backup held, which may have been sent since.
func TestRestoredDatabaseDropsAnEarlierRestoresNotice(t *testing.T) {
	w := newRestoreWorld(t)
	queueNotices(t, w.srv, time.Now(), "admin@example.com")
	path := w.backup()
	d := &downSender{}
	w.wire = func(s *Server) { s.sender = d }
	w.restore(path)
	waitFor(t, func() bool { return len(held(t, w.srv)) == 0 })
	if len(d.sent) != 1 || !strings.Contains(d.sent[0].Text, "signed everyone out") {
		t.Errorf("sent %+v, want the new restore's email alone", d.sent)
	}
}

// TestOwedRemovalTakesEffectWhenMade: a role that a restore could not take
// away stops admitting as soon as a later try takes it.
func TestOwedRemovalTakesEffectWhenMade(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	give := store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignPerson, Ref: "ivy@partner.org", How: store.AssignedByAdmin, CreatedAt: time.Now().Add(-time.Hour)}
	if err := w.srv.store.ApplyRoleChanges(ctx, []store.RoleAssignment{give}, nil, nil); err != nil {
		t.Fatal(err)
	}
	w.srv.forgetRoles()
	ivy := newClient(t, w.srv.Handler())
	loginAs(t, ivy, w.sender, "ivy@partner.org", nil)
	if err := w.st.SetOwedRemovals(ctx, []string{
		fmt.Sprintf(`{"l":"L","n":1,"g":1,"t":%d,"k":"role","a":[%q,"user","person","ivy@partner.org"]}`, time.Now().Unix(), staffHarnessApp),
		`{"l":"L","n":2,"g":1,"t":1,"k":"suspend","a":["ivy@partner.org"]}`,
		`not a removal`,
	}); err != nil {
		t.Fatal(err)
	}
	if rec := ivy.get("/verify", guardFor(staffHarnessApp)); rec.Code != 200 {
		t.Fatalf("before: %d", rec.Code)
	}
	w.srv.makeOwedRemovals(ctx, w.g)
	if rec := ivy.get("/verify", guardFor(staffHarnessApp)); rec.Code == 200 {
		t.Error("ivy is still admitted")
	}
	if owed, _ := w.st.OwedRemovals(ctx); len(owed) != 1 || owed[0] != "not a removal" {
		t.Errorf("still owed: %q", owed)
	}
}

// TestRestoreNoticeUnconfirmed: a mail server that takes the message and does
// not say so is given it three times, and Home does not say that the email
// was not sent.
func TestRestoreNoticeUnconfirmed(t *testing.T) {
	ctx := context.Background()
	srv, _ := testServer(t)
	d := &downSender{down: true}
	srv.sender = d
	start := srv.now()
	clock := start
	srv.now = func() time.Time { return clock }
	queueNotices(t, srv, start, "admin@example.com")
	round := func() {
		clock = clock.Add(time.Hour)
		srv.sendRestoreNotices(ctx)
	}
	round()
	round()
	d.down, d.mute = false, true
	round()
	clock = clock.Add(-time.Minute)
	round()
	if tries, _ := d.counts(); tries != 3 {
		t.Errorf("%d attempts, want the next an hour after one without an answer", tries)
	}
	item := func(title, detail string) {
		t.Helper()
		items := srv.restoreNoticeItems(ctx)
		if len(items) != 1 || items[0].Title != fmt.Sprintf(title, "admin@example.com") || items[0].Detail != fmt.Sprintf(detail, srv.noticeStamp(start)) {
			t.Errorf("Home says %+v", items)
		}
	}
	item(msgWaitRestoreUnsureTitle, msgWaitRestoreTrying)
	for range 80 {
		round()
	}
	if tries, _ := d.counts(); tries != 2+restoreNoticeUnconfirmed {
		t.Errorf("%d attempts, want two refused and %d without an answer", tries, restoreNoticeUnconfirmed)
	}
	item(msgWaitRestoreUnsureTitle, msgWaitRestoreUnsure)
}

// TestRestoreNoticeAfterAClockCorrection: a date set while the clock was
// ahead does not hold the email back, and attempts still end.
func TestRestoreNoticeAfterAClockCorrection(t *testing.T) {
	ctx := context.Background()
	srv, _ := testServer(t)
	d := &downSender{down: true}
	srv.sender = d
	right := srv.now()
	queueNotices(t, srv, right.Add(300*24*time.Hour), "admin@example.com")
	clock := right
	srv.now = func() time.Time { return clock }
	srv.sendRestoreNotices(ctx)
	if tries, _ := d.counts(); tries != 1 {
		t.Fatalf("%d attempts once the clock was right, want one", tries)
	}
	srv.sendRestoreNotices(ctx)
	if tries, _ := d.counts(); tries != 1 {
		t.Fatal("the wait after an attempt was not kept")
	}
	for range 200 {
		clock = clock.Add(time.Hour)
		srv.sendRestoreNotices(ctx)
	}
	if tries, _ := d.counts(); tries != restoreNoticeTries {
		t.Errorf("%d attempts, want %d", tries, restoreNoticeTries)
	}
}
