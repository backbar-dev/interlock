// The admission step of /verify: gathering what policy.Decide reads, and
// carrying out its decision.

package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/policy"
	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// guardOf is what the guard asked, from the headers it set. Every guard
// deletes a client's copies first, so each value is the guard's own.
func guardOf(r *http.Request) policy.Guard {
	return policy.Guard{
		Named:      wantsRoles(r),
		App:        strings.TrimSpace(r.Header.Get(headerApp)),
		Role:       strings.TrimSpace(r.Header.Get(headerRole)),
		Person:     requiresPerson(r),
		Host:       forwardedHost(r),
		DotSegment: hasDotSegment(r.Header.Get("X-Forwarded-Uri")),
		OlderGuard: r.Header.Get("X-Auth-Policy") != "",
		Readers:    readersOf(r),
		// A guard sends one line at most; a second is refused rather than
		// joined.
		ReadersRepeated: len(r.Header.Values(headerReaders)) > 1,
	}
}

// headerReaders is the kinds of reader a route admits (A10.2), which a
// guard may send. Every guard deletes a client's copy first.
const headerReaders = "X-Auth-Readers"

// readersOf reads X-Auth-Readers: the kinds it names among person, network
// and card. A request without the header admits people only, with no
// network reader and no card (A10.2, revision 13). Any other word is
// ignored, so a header that names no known kind admits nobody.
func readersOf(r *http.Request) map[string]bool {
	vals := r.Header.Values(headerReaders)
	if len(vals) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, v := range vals {
		for k := range strings.SplitSeq(v, ",") {
			switch k = strings.ToLower(strings.TrimSpace(k)); k {
			case policy.ReaderPerson, policy.ReaderNetwork, policy.ReaderCard:
				out[k] = true
			}
		}
	}
	return out
}

// holdsCardToPages reports whether a card for app is held to the app's card
// pages: the app declares any, and is not released by cardReachesRole. Every
// other app that declares card pages keeps the hold, whatever other lines it
// has, so it fails closed.
func (s *Server) holdsCardToPages(app string) bool {
	a := s.appRoles.Apps[app]
	return a != nil && len(a.CardPages) > 0 && !cardReachesRole(a)
}

// cardReachesRole reports whether a card for a reaches every route that its
// role reaches: a has a @card-may-hold line and no @card-role line, as
// Machine writes a Backbar copy since round 24. Such a card holds one role
// declared with card: true, and reaches every route that admits that role
// or user and whose readers Machine lists card on, with every method the
// route allows, forms and assets included, and no other route (A3, owner,
// 16 December 2026). roles.Admits and the route's readers decide that; a
// scan still lands on the card page. An app with a @card-role line is
// hand-written or from an older Machine, and a @network-grant line alone
// does not release it (review of #43).
func cardReachesRole(a *roles.App) bool {
	return len(a.CardHolds) > 0 && len(a.CardRoles) == 0
}

// notCardPage reports whether the guarded request is anything but a GET of
// one of app's card pages, the path compared exactly, with case and with
// no decoding, and the query left aside (A10.5).
func (s *Server) notCardPage(r *http.Request, app string) bool {
	if r.Header.Get("X-Forwarded-Method") != http.MethodGet {
		return true
	}
	a := s.appRoles.Apps[app]
	if a == nil {
		return true
	}
	path, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Uri"), "?")
	for _, p := range a.CardPages {
		if p.Path == path {
			return false
		}
	}
	return true
}

// decisionInput gathers what policy.Decide reads for r: id is the session,
// already renewed when renewed is set, or nil for a request with none.
// verify checks role data before renewing a session. Without a session
// only a route that can admit a network needs to look up roles.
func (s *Server) decisionInput(r *http.Request, id *session.Identity, renewed bool) policy.Input {
	g := guardOf(r)
	// A card is held to its app's card pages at every route of an app that
	// declares any (A10.5), unless the app has @card-may-hold and no
	// @card-role, where the route's readers and the card's one role decide
	// (cardReachesRole). The catalogue's role gates list every kind, and at
	// an app with no card pages a card reaches what its role reaches.
	g.NotCardPage = s.holdsCardToPages(g.App) && s.notCardPage(r, g.App)
	rd := policy.Reader{Kind: policy.NoSession, Addr: clientAddr(r)}
	in := policy.Input{Now: s.now(), Guard: g, Reader: rd, Manifest: s.appRoles}
	if id == nil {
		if !g.Named || !g.Admits(policy.ReaderNetwork) {
			return in
		}
		in.RoleDataUnavailable = s.rolesUnavailable(r.Context())
	}
	st := s.roleData(r.Context())
	if id != nil {
		rd.Email, rd.Groups, rd.Renewed = id.Email, id.Groups, renewed
		// Only a session started with a verified passkey carries the
		// mark; the policy reads it for a person's own sign-in alone.
		rd.VerifiedPasskey = s.cfg.PasskeysEnabled && id.PK != 0 && id.PKV
		// With TOTP disabled adminTierHeld alone is no proof of a step.
		rd.AdminStep = s.cfg.TOTPEnabled && s.adminTierHeld(id) && s.policy.Role(id.Email) == authz.RoleAdmin
		rd.StaffStep = s.staffStepFresh(r.Context(), id)
		// Standing is read from the role data in memory, which the write
		// of a suspension updates under the lock (standing.go). The policy
		// reads it for a person's own sign-in alone.
		rd.Suspended = standingCheckable(id.Kind) && s.suspendedInRoleData(st, id.Email)
		switch id.Kind {
		case "":
			rd.Kind = policy.Staff
		case session.KindMember:
			rd.Kind = policy.Member
		case session.KindGuest:
			rd.Kind = policy.Guest
		case session.KindBreakGlass:
			rd.Kind = policy.Card
			if c, ok := st.cards[id.Card]; ok {
				rd.Card = &policy.CardState{App: c.App, Role: c.Role, Active: c.Status == store.BreakGlassActive}
			}
		case session.KindSmoke:
			rd.Kind = policy.Smoke
		default:
			// A kind this switch does not map is refused at every guard,
			// never taken for a request with no session.
			rd.Kind = policy.Unknown
		}
	}
	in.Reader = rd
	in.Grants = policy.Grants{
		Assignments: st.assignments,
		Domains:     st.domains,
		Networks:    s.cfg.NetworkRanges,
		StaffOnly:   st.staffOnly,
	}
	return in
}

// admitSession decides the admission step for a session that has been looked
// up and renewed (renewed is set when this request renewed it), once verify
// has found the role data available, and carries
// the decision out. A refusal by role that a fresh read of the person's
// groups could change re-reads them once, in case an administrator has just
// added them to a list: when they have changed, the session is renewed with
// them and decided a second time.
func (s *Server) admitSession(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time, renewed bool) {
	d := policy.Decide(s.decisionInput(r, id, renewed))
	// A guest's or member's groups without the lists that have become staff
	// only, which the recheck compares.
	id.Groups = d.Groups
	if d.MayRecheck && !s.groupRecheck.fresh(id.Email, id.Groups, now) {
		gen := s.groupRecheck.generation()
		current, ok := s.currentGroups(r, id)
		switch {
		case !ok:
		case current == id.Groups:
			s.groupRecheck.confirm(id.Email, id.Groups, now, gen)
		default:
			var groups *string
			if current != "" {
				groups = &current
			}
			if !s.renewSessionWith(w, r, id, now, groups) {
				return
			}
			d = policy.Decide(s.decisionInput(r, id, true))
		}
	}
	s.carryOut(w, r, id, d, now)
}

// admittedIdentity is Remote-User and Remote-Email for a reader admitted with
// a session. A card is sent as "card:" and its number, with Remote-Email
// empty, and its label stays at the gateway (A3). A person is sent as the
// decision's user in both.
func admittedIdentity(id *session.Identity, d policy.Decision) (user, email string) {
	if d.Reader == policy.ReaderCard {
		return "card:" + strconv.FormatInt(id.Card, 10), ""
	}
	return d.User, d.User
}

// carryOut answers a decision: it logs the refusals in order, notes the
// reason for the decision log, and admits, refuses or answers 503. id is nil
// for a request with no session. A request with no session sent to sign in
// is answered by verify itself.
func (s *Server) carryOut(w http.ResponseWriter, r *http.Request, id *session.Identity, d policy.Decision, now time.Time) {
	s.logRefusals(r, id, d)
	noteReason(w, d.Reason)
	switch d.Outcome {
	case policy.Allow:
		if d.Reader == policy.ReaderNetwork {
			// Only the pre-grant manifest can return legacy network roles.
			s.admit(w, d.App, "", "", strings.Join(d.Roles, ","), d.Reader, s.now())
			return
		}
		s.access.record(r.Context(), id.Email, r.Header.Get("X-Forwarded-Host"), id.Kind, now)
		// A person's admission keeps their roles in the app from being
		// removed as unused (access_review.go). Any admission counts, not
		// only one their own grant made: the review then errs towards
		// keeping a role. A guest counts only while holding a grant in the
		// app given to their address.
		switch {
		case personSession(id):
			s.roleUse.record(r.Context(), id.Email, d.App, now, nil)
		case id.Kind == session.KindGuest:
			s.roleUse.record(r.Context(), id.Email, d.App, now, func() bool { return s.holdsPersonGrant(r.Context(), id.Email, d.App, now) })
		}
		user, email := admittedIdentity(id, d)
		s.admit(w, d.App, user, email, strings.Join(d.Roles, ","), d.Reader, now)
	case policy.Unavailable:
		s.renderUnavailable(w, s.reconstructOriginalURL(r))
	case policy.DeniedPersonOnly:
		s.redirectToDeniedPerson(w, r)
	case policy.DeniedPasskey:
		s.redirectToDeniedPasskey(w, r)
	case policy.DeniedSecondFactor:
		if s.cfg.TOTPEnabled && s.mayTakeStep(r.Context(), id) {
			rd := authz.SafeRedirect(s.reconstructOriginalURL(r), s.cfg.Domain, s.cfg.DefaultRedirect)
			http.Redirect(w, r, s.stepUpURL(rd), http.StatusFound)
		} else if s.cfg.PasskeysEnabled {
			s.redirectToDeniedPasskey(w, r)
		} else {
			s.redirectToDenied(w, r)
		}
	case policy.DeniedSuspended:
		// A session of a suspended address should not exist (suspending
		// ends it), so one seen here is a fault such as a restored
		// database. It is ended, the sites are asked to delete what they
		// saved for it, and the request goes to sign in, where the person
		// is told only after proving the address.
		s.endThisSession(w, r, id)
		s.markIfEnded(w, r, now)
		s.redirectToLogin(w, r)
	default:
		s.redirectToDenied(w, r)
	}
}

// logRefusals writes a decision's refusal log lines (ASVS V16.3.2). Each is
// bounded, since every request through a guard can reach it. The path
// itself is never logged; it may carry an app's token.
func (s *Server) logRefusals(r *http.Request, id *session.Identity, d policy.Decision) {
	host := r.Header.Get("X-Forwarded-Host")
	for _, f := range d.Refusals {
		switch f.Kind {
		case policy.RefusedNoApp:
			s.logRefusal(refusedGuard, r, "a guard that names no app", "host", host)
		case policy.RefusedPersonOnly:
			s.logRefusal(refusedRole, r, "a card at a guard that admits only a person", "card", id.Email, "host", host)
		case policy.RefusedGuard:
			kind := refusedGuard
			if f.Problem == policy.ProblemDotSegment {
				kind = refusedDots
			}
			s.logRefusal(kind, r, "a guard the app roles manifest does not allow", "app", d.App, "role", d.Role, "host", host, "problem", f.Problem)
		case policy.RefusedPasskey:
			s.logRefusal(refusedRole, r, "the app admits only a sign-in made with a verified passkey", "reader", readerKind(id), "email", id.Email, "app", d.App, "host", host)
		case policy.RefusedSecondFactor:
			s.logRefusal(refusedRole, r, "the server requires a second factor", "reader", readerKind(id), "email", id.Email, "app", d.App, "host", host)
		case policy.RefusedRole:
			s.logRefusal(refusedRole, r, "the reader holds no role in the app that admits them", "reader", readerKind(id), "email", id.Email, "app", d.App, "role", d.Role, "host", host)
		}
	}
}
