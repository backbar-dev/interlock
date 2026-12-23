// The emails that tell the administrators of a restore, kept in the database
// until each has been sent.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/store"
)

const (
	// restoreNoticeFor is how long the gateway tries to send a notice.
	restoreNoticeFor = 3 * 24 * time.Hour
	// restoreNoticeGap is the longest wait between two attempts; the first
	// waits a minute, and each wait is twice the one before.
	restoreNoticeGap = time.Hour
	// restoreNoticeShown is how long Home says that a notice was never sent.
	restoreNoticeShown = 30 * 24 * time.Hour
	// restoreNoticeTimeout bounds one attempt.
	restoreNoticeTimeout = 20 * time.Second
)

// restoreNoticeWait is the wait after attempt number tries (from 0).
func restoreNoticeWait(tries int) time.Duration {
	if tries > 6 {
		return restoreNoticeGap
	}
	return min(time.Minute<<tries, restoreNoticeGap)
}

// sendRestoreNotices attempts each notice that is due. An attempt is counted
// before it is made, so a restart in the middle of one does not begin again
// at once, and a notice is deleted as soon as the mailer has accepted it. A
// notice is therefore sent twice only when the gateway is stopped, or the
// database fails, between those two moments. The lock keeps one round at a
// time, so two rounds never send the same notice.
func (s *Server) sendRestoreNotices(ctx context.Context) {
	s.restoreNotices.Lock()
	defer s.restoreNotices.Unlock()
	ns, err := s.store.RestoreNotices(ctx)
	if err != nil {
		slog.Error(restoreguard.LogNotice, "err", logErr(err))
		return
	}
	for _, n := range ns {
		if ctx.Err() != nil {
			return
		}
		now := s.now()
		var err error
		switch {
		case !slices.Contains(s.cfg.AdminEmails, n.Address), n.Stopped && now.Sub(n.QueuedAt) > restoreNoticeShown:
			// No longer an administrator, or shown for long enough.
			err = s.store.DropRestoreNotice(ctx, n.ID)
		case n.Stopped || n.NextAt.After(now):
		default:
			err = s.sendRestoreNotice(ctx, n, now)
		}
		if err != nil {
			slog.Error(restoreguard.LogNotice, "err", logErr(err))
		}
	}
}

func (s *Server) sendRestoreNotice(ctx context.Context, n store.RestoreNotice, now time.Time) error {
	next := now.Add(restoreNoticeWait(n.Tries))
	if err := s.store.ClaimRestoreNotice(ctx, n.ID, next); err != nil {
		return err
	}
	sending, cancel := context.WithTimeout(ctx, restoreNoticeTimeout)
	defer cancel()
	err := s.sender.Send(sending, email.Message{To: n.Address, Subject: n.Subject, Text: n.Text, HTML: n.HTML})
	if err == nil {
		return s.store.DropRestoreNotice(ctx, n.ID)
	}
	stop := next.Sub(n.QueuedAt) > restoreNoticeFor
	slog.Error(restoreguard.LogNotice, "tries", n.Tries+1, "last", stop, "err", logErr(err))
	return s.store.FailRestoreNotice(ctx, n.ID, stop)
}

// restoreNoticeItems are Home's lines for the notices that have not reached
// an administrator: one for those still being tried, and one for those the
// gateway has stopped trying to send.
func (s *Server) restoreNoticeItems(ctx context.Context) []waitItem {
	ns, err := s.store.RestoreNotices(ctx)
	if err != nil {
		slog.Error(restoreguard.LogNotice, "err", logErr(err))
		return nil
	}
	var out []waitItem
	for _, stopped := range []bool{true, false} {
		var to []string
		var at time.Time
		for _, n := range ns {
			if n.Failed && n.Stopped == stopped {
				to, at = append(to, n.Address), n.QueuedAt
			}
		}
		if len(to) == 0 {
			continue
		}
		detail := msgWaitRestoreTrying
		if stopped {
			detail = msgWaitRestoreStopped
		}
		out = append(out, waitItem{Bad: true, Icon: waitIconAdmin, Title: fmt.Sprintf(msgWaitRestoreTitle, joinAnd(to)),
			Detail: strings.TrimSpace(fmt.Sprintf(detail, s.noticeStamp(at))), Button: msgWaitOpenAudit, Href: "/admin/audit"})
	}
	return out
}
