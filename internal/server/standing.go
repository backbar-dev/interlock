// The standing of an address: in good standing, or with its access
// suspended (design-docs/proposals/standing.md). One row in the store is the
// whole state. Sign-in reads it from the store, after the person has proved
// the address; admission reads it from the role data in memory.

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The words of the pages. The first four are approved by the owner. The rest
// are DRAFTS awaiting the owner's approval.
const (
	msgStandingGood      = "In good standing"
	msgStandingSuspended = "Access suspended"
	msgStandingSuspend   = "Suspend access"
	msgStandingRestore   = "Restore access"

	// The person's page.
	msgStandingLabel = "Standing"
	// msgStandingOverridden is shown under a suspension that the settings
	// override, because the address is in ADMIN_EMAILS.
	msgStandingOverridden = "The settings list this address as an administrator, so the suspension on record is not applied."
	// The confirmation, one sentence for each paragraph.
	msgStandingAskEnds    = "A suspension signs %s out on every device, and refuses every later sign-in and request from that address."
	msgStandingAskKeeps   = "A suspension keeps the roles, list memberships, team memberships, passkeys, end dates and open invitations that the address holds."
	msgStandingAskAddress = "A suspension only stops this address, including any tagged form such as name+tag@example.com. The person's other addresses still work."
	msgStandingAskCards   = "A suspended person can still use a break-glass card or a listed network."
	msgStandingAskReview  = "The access review continues during a suspension, so an unused role can be removed before access is restored."
	msgStandingAskRestore = "Restoring access returns what the address still holds."

	// The page a person sees when the address has proved itself and is
	// suspended.
	msgStandingPage = "We have not signed you in, because access for this address is suspended. You can contact an administrator to have access restored."

	// The notices after an action, and the refusals.
	msgNoticeSuspended    = "Access for this address has been suspended, and every sign-in of the address has ended."
	msgNoticeRestored     = "Access for this address has been restored."
	msgWarnSuspendFailed  = "The suspension has not been saved. Please try again."
	msgWarnRestoreFailed  = "Access has not been restored. Please try again."
	msgWarnSuspendAdmin   = "The suspension has not been saved, because the settings list this address as an administrator."
	msgWarnSuspendAddress = "The suspension has not been saved, because the address is not a full email address."

	// The email to the other administrators.
	msgStandingSubjectOn  = "Access for %s has been suspended"
	msgStandingLineOn     = "Suspended access for %s"
	msgStandingSubjectOff = "Access for %s has been restored"
	msgStandingLineOff    = "Restored access for %s"
	// The invitation check's rows (admin_invite_send.go), in the form of the
	// rows beside them.
	// Shown when an invitation is not sent again to a suspended address.
	msgInviteSuspended     = "The invitation has not been sent again, because access for this address is suspended."
	msgCheckSuspended      = "Left out, because access for this address is suspended."
	msgCheckStandingUnread = "Left out, because the standing of this address could not be read."
)

// errSuspended means the address a sign-in is for has its access suspended.
// It is not errGrantGone: the person is told that access is suspended, and
// an old cookie is refused rather than kept.
var errSuspended = errors.New("the address has its access suspended")

// standingKey is the address in the form in which its standing is stored and
// compared: trimmed, in lower case, with any +tag removed. Every check of
// standing goes through it.
func standingKey(email string) string { return authz.BaseAddress(email) }

// isSysadminAddress reports whether the address, in any tagged form, is in
// ADMIN_EMAILS. A suspension never applies to such an address: the settings
// win.
func (s *Server) isSysadminAddress(email string) bool {
	key := standingKey(email)
	for _, a := range s.cfg.AdminEmails {
		if standingKey(a) == key {
			return true
		}
	}
	return false
}

// standingCheckable reports whether a session's kind is a person's own
// sign-in, which standing applies to. A card and the deploy check's session
// identify nobody.
func standingCheckable(kind string) bool {
	return kind != session.KindBreakGlass && kind != session.KindSmoke
}

// suspendedNow reads from the store whether the address has its access
// suspended. A sysadmin's address is never suspended. An error means the
// standing cannot be told, and the caller refuses.
func (s *Server) suspendedNow(ctx context.Context, email string) (bool, error) {
	return s.suspendedIn(ctx, s.store, email)
}

// suspendedIn is suspendedNow for a store taken earlier, as a notice's own
// goroutine does.
func (s *Server) suspendedIn(ctx context.Context, st store.Store, email string) (bool, error) {
	if s.isSysadminAddress(email) {
		return false, nil
	}
	return st.Suspended(ctx, standingKey(email))
}

// standingAfterProof is the first check of standing in a sign-in, made as
// soon as the person has proved the address, before an invitation is
// accepted or anything else is spent. It reports whether the sign-in goes
// on; when it does not, the response has been written. Nothing before proof
// reads the standing.
func (s *Server) standingAfterProof(w http.ResponseWriter, r *http.Request, email, rd, event string) bool {
	on, err := s.suspendedNow(r.Context(), email)
	switch {
	case err != nil:
		slog.Error("standing: reading the suspension", "email", logValue(email), "err", logErr(err))
		s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: "Something went wrong", Redirect: rd})
		return false
	case on:
		s.refuseSuspended(w, r, email, rd, event)
		return false
	}
	return true
}

// refuseSuspended answers a person who has proved a suspended address: no
// session starts, and the page says that access is suspended.
func (s *Server) refuseSuspended(w http.ResponseWriter, r *http.Request, email, rd, event string) {
	s.recordAuth(r, email, event, store.AuthOutcomeDenied)
	s.sessions.ClearState(w)
	s.render(w, http.StatusForbidden, "message", pageData{Title: msgStandingSuspended, Message: msgStandingPage, Redirect: rd})
}

// matchPerson picks the sessions of a person's own sign-in whose address has
// the standing key: any tagged form of it.
func matchPerson(key string) func(*store.Session) bool {
	return func(x *store.Session) bool {
		return standingCheckable(x.Kind) && standingKey(x.Email) == key
	}
}

// setSuspendedInMemory updates the copy of the role data in the same step as
// the row is written, so that admission refuses at once. A copy never read
// is read from the store when it first is.
func (s *Server) setSuspendedInMemory(key string, on bool) {
	s.roleCache.mu.Lock()
	defer s.roleCache.mu.Unlock()
	if !s.roleCache.have {
		return
	}
	next := make(map[string]bool, len(s.roleCache.state.suspended)+1)
	for k, v := range s.roleCache.state.suspended {
		next[k] = v
	}
	if on {
		next[key] = true
	} else {
		delete(next, key)
	}
	s.roleCache.state.suspended = next
}

// suspendedInRoleData reports whether the role data in memory holds the
// address as suspended. A sysadmin's address is never suspended.
func (s *Server) suspendedInRoleData(st roleState, email string) bool {
	return st.suspended[standingKey(email)] && !s.isSysadminAddress(email)
}

// postedAddress reads the address a standing form posts, normalised as the
// sign-in page normalises it and with any +tag removed. ok is false for an
// address the sign-in page would refuse.
func postedAddress(r *http.Request) (key string, ok bool) {
	e := normalizeEmail(r.PostFormValue("email"))
	if !plainAddress(e) {
		return "", false
	}
	return standingKey(e), true
}

// handleAdminSuspend suspends one address's access: its sessions end first,
// and the row is written under the lock every sign-in takes.
func (s *Server) handleAdminSuspend(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	key, ok := postedAddress(r)
	// A local part that begins with "+" is not suspended: its tag could not
	// be told from the address.
	if !ok || strings.HasPrefix(key, "+") {
		s.redirectDone(w, r, peoplePath, "suspend-address", "")
		return
	}
	if s.isSysadminAddress(key) {
		s.redirectDone(w, r, personHref(key), "suspend-admin", "")
		return
	}
	ctx, by, now := r.Context(), s.adminActor(r), s.now()
	err := s.revokeAnd(ctx, []string{key}, matchPerson(key), now, func() error {
		if err := s.store.SuspendAccess(ctx, key, by, now); err != nil {
			return err
		}
		s.setSuspendedInMemory(key, true)
		return nil
	})
	if err != nil {
		slog.Error("standing: suspending", "email", logValue(key), "err", logErr(err))
		s.redirectDone(w, r, personHref(key), "suspend-failed", "")
		return
	}
	s.auditAdmin(r, store.AdminActionAccessSuspend, key, "")
	s.emailOtherAdmins(by, fmt.Sprintf(msgStandingSubjectOn, key), []string{fmt.Sprintf(msgStandingLineOn, key)})
	s.redirectDone(w, r, personHref(key), "access-suspended", "")
}

// handleAdminRestore lifts a suspension. It is allowed for any address that
// passes the address check, an administrator's included, so that a row left
// from before the address joined ADMIN_EMAILS can be cleared.
func (s *Server) handleAdminRestore(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	key, ok := postedAddress(r)
	if !ok {
		s.redirectDone(w, r, peoplePath, "suspend-address", "")
		return
	}
	ctx := r.Context()
	l := s.live
	l.write.Lock()
	err := s.store.RestoreAccess(ctx, key)
	if err == nil {
		s.setSuspendedInMemory(key, false)
	}
	l.write.Unlock()
	if err != nil {
		slog.Error("standing: restoring", "email", logValue(key), "err", logErr(err))
		s.redirectDone(w, r, personHref(key), "restore-failed", "")
		return
	}
	s.auditAdmin(r, store.AdminActionAccessRestore, key, "")
	s.emailOtherAdmins(s.adminActor(r), fmt.Sprintf(msgStandingSubjectOff, key), []string{fmt.Sprintf(msgStandingLineOff, key)})
	s.redirectDone(w, r, personHref(key), "access-restored", "")
}

// standingView is what the person's page shows about standing.
type standingView struct {
	Label, State string
	// Note says why the suspension on record is not applied.
	Note string
	// Suspended is true when a row is held; CanSuspend when the address may
	// be suspended (it is not an administrator's).
	Suspended, CanSuspend bool
	Ask                   []string
	Suspend, Restore      string
}

// standingOf is the person's page's standing for an address.
func (s *Server) standingOf(ctx context.Context, addr string) (standingView, error) {
	key := standingKey(addr)
	on, err := s.store.Suspended(ctx, key)
	if err != nil {
		return standingView{}, err
	}
	admin := s.isSysadminAddress(key)
	v := standingView{Label: msgStandingLabel, State: msgStandingGood, Suspended: on, CanSuspend: !on && !admin,
		Suspend: msgStandingSuspend, Restore: msgStandingRestore,
		Ask: []string{fmt.Sprintf(msgStandingAskEnds, key), msgStandingAskKeeps, msgStandingAskAddress, msgStandingAskCards, msgStandingAskReview, msgStandingAskRestore}}
	if on && !admin {
		v.State = msgStandingSuspended
	}
	if on && admin {
		v.Note = msgStandingOverridden
	}
	return v, nil
}

// warnSuspendedAdmins logs one warning at start-up when an address in
// ADMIN_EMAILS has a suspension row. The settings win, so the row is not
// applied; the count is logged, never an address.
func (s *Server) warnSuspendedAdmins(ctx context.Context, logf func(string, ...any)) {
	rows, err := s.store.ListSuspended(ctx)
	if err != nil {
		slog.Error("standing: reading the suspensions for the start-up check", "err", logErr(err))
		return
	}
	n := 0
	for _, x := range rows {
		if s.isSysadminAddress(x.Email) {
			n++
		}
	}
	if n > 0 {
		logf("WARNING: standing: %d %s in ADMIN_EMAILS with a suspension on record. The settings override a suspension, so it is not applied. Restore access on the person's page to clear the row.",
			n, pluralWord(n, "address is", "addresses are"))
	}
}

// loginEvent is the sign-in audit event for a session started with a
// passkey (pk is its ID) or an emailed code (zero).
func loginEvent(pk int64) string {
	if pk != 0 {
		return store.AuthEventPasskey
	}
	return store.AuthEventVerify
}

// standingRefusesInvite leaves an address whose access is suspended out of
// an invitation, whatever its tagged form, and one whose standing cannot be
// read. It reports whether it did, setting the row's words.
func (s *Server) standingRefusesInvite(row *checkRow, email string) bool {
	on, err := s.suspendedNow(context.Background(), email)
	switch {
	case err != nil:
		slog.Error("standing: reading the suspension for an invitation", "email", logValue(email), "err", logErr(err))
		row.Says, row.LeftOut = msgCheckStandingUnread, true
	case on:
		row.Says, row.LeftOut = msgCheckSuspended, true
	default:
		return false
	}
	return true
}
