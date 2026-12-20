package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// Sessions are kept by the gateway. The cookie carries a random token, and
// the sessions table holds its hash with everything the session says: the
// address, kind, groups, admin step, the passkey or card behind it, and when
// it was signed in, renewed and last seen. Ending a session is deleting its
// row, wherever the request for it comes from.
//
// The rows are held in memory, loaded at start and written through on every
// change (the database first, so a failed write changes nothing), so a request
// finds its session with a map lookup and the database being unavailable
// leaves existing sessions working. This assumes one gateway process per
// database, which lockDatabase enforces.
type liveSessions struct {
	// write serialises every change, so the maps and the table never
	// disagree: a sign-in and a revocation at the same moment are applied in
	// one order to both.
	write  sync.Mutex
	mu     sync.RWMutex
	byHash map[string]*store.Session
	byID   map[int64]*store.Session
	swept  time.Time
	// groupsChangedAt is when a membership last changed (Unix seconds). A
	// session whose groups were worked out at or before it renews at its
	// next request (groupsStale).
	groupsChangedAt int64
	// cutoffs mirrors session_cutoffs. It only grows, so a refusal read
	// from it without the write lock is final.
	cutoffs map[string]int64
	// cutoffAt is each cutoff written since the gateway started, to the
	// instant, so a sign-in under way when its address's sessions are
	// ended starts none after (signInEnded).
	cutoffAt map[string]time.Time
	// ended mirrors ended_sessions: the sessions that were ended rather
	// than left to expire, by token hash, until they would have expired
	// (signed_out_mark.go).
	ended map[string]store.EndedSession
	// addrs holds each app address's own token for a session, by the
	// token's hash, and addrsOf each session's address tokens (handoff.go).
	// A token names its session by ID, so ending the session ends every
	// address's cookie with it.
	addrs   map[string]*store.SessionAddress
	addrsOf map[int64][]string
	// cookieAt is when the gateway last set each session cookie, by its
	// token's hash, so that each address's cookie is renewed on its own
	// time (cookieDue). It is kept in memory only: after a restart a cookie
	// counts from when its token was made, so it is renewed early, never
	// late.
	cookieAt map[string]time.Time
}

// seenEvery is how often a session's last-seen time is written to the
// database. It is kept in memory at every request.
const seenEvery = 5 * time.Minute

// sweepEvery is how often expired sessions are deleted.
const sweepEvery = time.Hour

// groupsKey stores the time of the last membership change in the
// session_cutoffs table. It has no "@", so it is never a person's address.
const groupsKey = "groups"

func loadSessions(ctx context.Context, st store.Store, now time.Time) (*liveSessions, error) {
	rows, err := st.ListSessions(ctx, now)
	if err != nil {
		return nil, err
	}
	cut, err := st.ListSessionCutoffs(ctx)
	if err != nil {
		return nil, err
	}
	ended, err := st.ListEndedSessions(ctx, now)
	if err != nil {
		return nil, err
	}
	// A cutoff stored while the clock ran ahead is brought back to now, so
	// it cannot refuse sign-ins, or make every session renew, until the
	// clock catches up.
	for k, at := range cut {
		if at > now.Unix() {
			cut[k] = now.Unix()
		}
	}
	addrs, err := st.ListSessionAddresses(ctx, now)
	if err != nil {
		return nil, err
	}
	l := &liveSessions{byHash: map[string]*store.Session{}, byID: map[int64]*store.Session{}, groupsChangedAt: cut[groupsKey], cutoffs: cut, cutoffAt: map[string]time.Time{}, ended: ended,
		addrs: map[string]*store.SessionAddress{}, addrsOf: map[int64][]string{}, cookieAt: map[string]time.Time{}}
	for i := range rows {
		x := rows[i]
		l.byHash[string(x.Hash)], l.byID[x.ID] = &x, &x
	}
	for i := range addrs {
		if l.byID[addrs[i].SessionID] != nil {
			l.addAddressLocked(&addrs[i])
		}
	}
	return l, nil
}

// identityOf is the session a row describes, as the handlers read it. It is
// a copy, so a handler may change it for its own response.
func identityOf(x *store.Session) *session.Identity {
	return &session.Identity{
		Email: x.Email, Groups: x.Groups, Kind: x.Kind,
		Iat: x.Renewed.Unix(), TTL: int64(x.TTL.Seconds()),
		TOTP: x.TOTP, Step: x.Step, StaffStep: x.StaffStep, PK: x.Passkey, Card: x.Card,
		Auth: x.SignedIn.Unix(), SID: x.ID,
		PKV: x.PasskeyVerified && x.Passkey != 0,
	}
}

// expiry is when a session renewed at now with lifetime ttl expires: ttl
// from now, but never later than SESSION_MAX_AGE from sign-in.
func (s *Server) expiry(signedIn, now time.Time, ttl time.Duration) time.Time {
	exp := now.Add(ttl)
	if max := s.cfg.SessionMaxAge; max > 0 && exp.After(signedIn.Add(max)) {
		exp = signedIn.Add(max)
	}
	return exp
}

// sessionLive reports whether a row is a session at now. On a health-class
// server every person's session is held to the idle limit, a session kept
// before the server became health-class included, so such a session ends
// SESSION_TTL after its last renewal whatever its own lifetime (A10.4).
func (s *Server) sessionLive(x *store.Session, now time.Time) bool {
	if !now.Before(x.Expires) {
		return false
	}
	if s.cfg.DataClass == config.DataClassHealth && x.Kind != session.KindBreakGlass && x.Kind != session.KindSmoke &&
		s.cfg.SessionTTL > 0 && !now.Before(x.Renewed.Add(s.cfg.SessionTTL)) {
		return false
	}
	max := s.cfg.SessionMaxAge
	return max <= 0 || now.Sub(x.SignedIn) <= max
}

// errSessionsUnavailable means the session could not be read because the
// database could not be reached. The caller answers 503 and leaves the cookie
// alone, rather than signing the person out.
var errSessionsUnavailable = errors.New("sessions unavailable")

// resolveSession finds the session a request's cookie names, and the
// cookie's token.
//
// On a request for an app address (atAddress), the cookie is that address's
// own token, and only a token issued for that address names a session
// there (resolveAddress).
func (s *Server) resolveSession(r *http.Request, now time.Time) (x *store.Session, token string) {
	if host, ok := atAddress(r); ok {
		return s.resolveAddress(r, host, now)
	}
	value, ok := s.sessions.SessionToken(r)
	if !ok {
		return nil, ""
	}
	token = value
	l := s.live
	l.mu.RLock()
	found := l.byHash[string(session.TokenHash(token))]
	var cp store.Session
	if found != nil {
		cp = *found
	}
	l.mu.RUnlock()
	if found == nil || !s.sessionLive(&cp, now) {
		return nil, ""
	}
	if now.Sub(cp.LastSeen) >= seenEvery && l.markSeen(cp.ID, now) {
		// Outside the write lock: a request never waits behind a sign-in or
		// a revocation for this. A failed write is not retried until the
		// next interval, and a write to a row deleted meanwhile changes
		// nothing.
		if err := s.store.TouchSession(r.Context(), cp.ID, now); err != nil {
			slog.Error("session last seen", "err", logErr(err))
		}
	}
	return &cp, token
}

// readSession is the only way the gateway reads a session outside /verify:
// the session the request's cookie names, if it is live. The deploy check's
// smoke session is no session here, so no page sees it (smoke.go).
func (s *Server) readSession(r *http.Request, now time.Time) (*session.Identity, bool) {
	x, _ := s.resolveSession(r, now)
	if x == nil || x.Kind == session.KindSmoke {
		return nil, false
	}
	// A session of a suspended address is refused here, as admission refuses
	// it, so the gateway's own pages hold the rule by construction. The
	// session is ended; a failure to end it still refuses the request.
	if standingCheckable(x.Kind) && s.suspendedInRoleData(s.roleData(r.Context()), x.Email) {
		id := identityOf(x)
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("end session", "email", logValue(x.Email), "err", logErr(err))
		}
		return nil, false
	}
	return identityOf(x), true
}

// startSession signs a person in: a new row, and a cookie naming it. A
// session the request already carried is replaced, since the browser keeps
// only one cookie; replacing it also gives a new token whenever the session
// gains the admin step.
//
// A session built from an existing one (id.SID set: the admin step) starts
// only if
// that session is still live under the write lock, so a revocation that
// lands after the handler read it cannot be outlived by its replacement.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, id session.Identity, ttl time.Duration, now time.Time) error {
	token, x, err := s.newSessionRow(r, id, ttl, now)
	if err != nil {
		return err
	}
	var replaced []int64
	if cur, _ := s.resolveSession(r, now); cur != nil {
		replaced = []int64{cur.ID}
	}
	l := s.live
	l.write.Lock()
	// The passkey or card behind the session is checked again under the
	// lock every revocation takes (revokeAnd), so a sign-in already under
	// way when it is removed or withdrawn cannot start a session after.
	err = s.grantStillValid(r.Context(), id)
	if err == nil && id.SID == 0 && s.signInEnded(id, now) {
		err = errGrantGone
	}
	if err == nil && id.SID != 0 {
		l.mu.RLock()
		_, live := l.byID[id.SID]
		l.mu.RUnlock()
		if !live {
			err = errGrantGone
		}
	}
	if err == nil {
		x.ID, err = s.store.CreateSession(r.Context(), x)
	}
	if err == nil {
		l.add(&x)
		// The replaced session is only one the browser can no longer name;
		// if deleting it fails, it expires on its own.
		if err := s.store.DeleteSessions(r.Context(), replaced); err != nil {
			slog.Error("replace session", "err", logErr(err))
		} else {
			l.drop(replaced)
		}
	}
	l.write.Unlock()
	if err != nil {
		return err
	}
	s.setSessionCookie(w, token, &x, now)
	s.sweepSessions(r.Context(), now)
	return nil
}

// signInEnded reports whether a sign-in that began at began has since been
// overtaken by an ending of every session of its address, or of everyone's:
// a sign out on every device, a guest deleting their account, or a sign out
// of everyone, written after the sign-in began. Its caller holds l.write, so
// an ending lands either before this check, and refuses the sign-in, or
// after the session is made, and ends it. A card's session is keyed by its
// card, which grantStillValid checks. A session built from an existing one
// (id.SID) is checked by that session's being live instead, since a
// revocation may spare the session making it. A cutoff from before the gateway
// started is known only to the second, so only a sign-in that began in an
// earlier second is refused by it. A cutoff later than now cannot have been
// written after the sign-in began; it is left over from a clock that ran
// ahead, and refuses nothing.
func (s *Server) signInEnded(id session.Identity, began time.Time) bool {
	if id.Kind == session.KindBreakGlass {
		return false
	}
	now := s.now()
	l := s.live
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, key := range []string{id.Email, standingKey(id.Email), everyoneKey} {
		if at, ok := l.cutoffAt[key]; ok && !began.After(at) && !at.After(now) {
			return true
		}
		if c := l.cutoffs[key]; began.Unix() < c && c <= now.Unix() {
			return true
		}
	}
	return false
}

// newSessionRow builds the row for a session under a new token. A session
// carried over from an existing row (id.SID and id.Iat set: a new token after
// a sign-out of other sessions) keeps the time its groups were worked out, so
// a membership change since then still makes it renew at its next request
// (groupsStale). A session whose groups were worked out just now (a sign-in,
// the admin step) is renewed now.
func (s *Server) newSessionRow(r *http.Request, id session.Identity, ttl time.Duration, now time.Time) (string, store.Session, error) {
	if ttl <= 0 {
		ttl = s.sessions.DefaultTTL()
	}
	token, err := session.NewToken()
	if err != nil {
		return "", store.Session{}, err
	}
	signedIn := now
	if id.Auth > 0 {
		signedIn = time.Unix(id.Auth, 0)
	}
	renewed := now
	if id.SID != 0 && id.Iat > 0 && id.Iat < now.Unix() {
		renewed = time.Unix(id.Iat, 0)
	}
	x := store.Session{
		Hash: session.TokenHash(token), Email: id.Email, Kind: id.Kind, Groups: id.Groups,
		TOTP: id.TOTP, Step: id.Step, StaffStep: id.StaffStep, Passkey: id.PK, Card: id.Card,
		SignedIn: signedIn, Renewed: renewed, TTL: ttl, Expires: s.expiry(signedIn, now, ttl),
		LastSeen: now, Device: deviceSummary(r.UserAgent()),
	}
	// A new token for an existing session keeps its passkey's grade, and
	// only a session that names a passkey has one.
	x.PasskeyVerified = id.PKV && id.PK != 0
	return token, x, nil
}

// endOthersAndRotate ends every session match picks other than the request's
// own (id.SID), and gives the request's own session a new token, as one
// change under the write lock: the new row is made first, then the old row
// and the others are deleted in one statement. If either write fails, nothing
// has changed (the new row, whose token was never sent, is deleted again) and
// the error is returned. If the request's own session has ended by the time
// the lock is held, nothing is done and mineLive is false. The cookie is set
// only once everything has been written.
func (s *Server) endOthersAndRotate(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time, match func(*store.Session) bool) (ended []store.Session, mineLive bool, err error) {
	token, x, err := s.newSessionRow(r, *id, s.sessions.SessionTTL(id), now)
	if err != nil {
		return nil, true, err
	}
	l := s.live
	l.write.Lock()
	l.mu.RLock()
	mineLive = l.byID[id.SID] != nil
	ids := []int64{id.SID}
	for xid, row := range l.byID {
		if xid != id.SID && match(row) {
			ids = append(ids, xid)
			ended = append(ended, *row)
		}
	}
	l.mu.RUnlock()
	if !mineLive {
		l.write.Unlock()
		return nil, false, nil
	}
	if err = s.grantStillValid(r.Context(), *id); errors.Is(err, errSuspended) {
		// The address has been suspended meanwhile: its sessions end with
		// the suspension, so the request's own session has ended too.
		l.write.Unlock()
		return nil, false, nil
	} else if err == nil {
		// The request's own session is given a new token, not ended, so
		// only the others are recorded as ended.
		x.ID, err = s.store.CreateSession(r.Context(), x)
		if err == nil {
			slices.Sort(ids[1:])
			if err = s.deleteSessions(r.Context(), ids, ended, now); err != nil {
				if derr := s.store.DeleteSessions(r.Context(), []int64{x.ID}); derr != nil {
					slog.Error("delete an unused new session", "err", logErr(derr))
				}
			}
		}
	}
	if err == nil {
		l.add(&x)
	}
	l.write.Unlock()
	if err != nil {
		return nil, true, err
	}
	s.setSessionCookie(w, token, &x, now)
	return ended, true, nil
}

func (l *liveSessions) add(x *store.Session) {
	l.mu.Lock()
	l.byHash[string(x.Hash)], l.byID[x.ID] = x, x
	l.mu.Unlock()
}

// Readers see the live tokens or their end records in a single change.
// Expiry and rotation remove tokens without marking them as signed out.
func (l *liveSessions) drop(ids []int64, ended ...store.EndedSession) {
	l.mu.Lock()
	for _, id := range ids {
		if x := l.byID[id]; x != nil {
			delete(l.byHash, string(x.Hash))
			delete(l.cookieAt, string(x.Hash))
			delete(l.byID, id)
		}
		// Every address's token for the session goes with it; the database
		// deletes their rows with the session's (ON DELETE CASCADE).
		for _, h := range l.addrsOf[id] {
			delete(l.addrs, h)
			delete(l.cookieAt, h)
		}
		delete(l.addrsOf, id)
	}
	for _, x := range ended {
		if cur, ok := l.ended[string(x.Hash)]; !ok || x.At.After(cur.At) {
			l.ended[string(x.Hash)] = x
		}
	}
	l.mu.Unlock()
}

// maxUASummary is how much of a User-Agent header deviceSummary reads.
const maxUASummary = 512

// deviceSummary names the browser and the system it runs on, such as
// "Safari on iPhone", for the list of sessions. Only the summary is kept.
func deviceSummary(ua string) string {
	// Only the start of the header is read: a real browser names itself
	// well within it, and a header padded to its limit costs no more to
	// summarise than any other, so the sign-in code path (which summarises
	// for the email) takes no longer for an address that may sign in.
	if len(ua) > maxUASummary {
		ua = ua[:maxUASummary]
	}
	browser := ""
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	system := ""
	switch {
	case strings.Contains(ua, "iPhone"):
		system = "iPhone"
	case strings.Contains(ua, "iPad"):
		system = "iPad"
	case strings.Contains(ua, "Android"):
		system = "Android"
	case strings.Contains(ua, "Windows"):
		system = "Windows"
	case strings.Contains(ua, "CrOS"):
		system = "ChromeOS"
	case strings.Contains(ua, "Macintosh"):
		system = "Mac"
	case strings.Contains(ua, "Linux"):
		system = "Linux"
	}
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "":
		return browser
	default:
		return system
	}
}
