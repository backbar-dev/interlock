package server

import (
	"context"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The functions here are for cmd/dataformat alone, which writes
// deploy/data.json. They run the server's own code on fixed input, so that
// the file changes when what the server stores, or how it reads what is
// stored, changes.

// dataFormatServer is a server with the fixed settings and clock that the
// samples are made with.
func dataFormatServer(st store.Store, at time.Time) *Server {
	return &Server{
		cfg: &config.Config{SessionSecret: make([]byte, 32), OTPTTL: time.Hour, SessionMaxAge: 48 * time.Hour,
			AdminEmails: []string{"admin@example.com"}},
		store: st, loc: time.UTC, now: func() time.Time { return at },
	}
}

// WriteDataSamples stores, in st, the rows that a start and a sign-in write
// from values the server makes itself: the key check, a code's hash and a
// passkey challenge.
func WriteDataSamples(ctx context.Context, st store.Store, keys *secretbox.Keyring, at time.Time) error {
	s := dataFormatServer(st, at)
	quiet := func(string, ...any) {}
	if err := resealDerived(ctx, st, s.cfg.SessionSecret, keys, quiet); err != nil {
		return err
	}
	if err := rotateSealed(ctx, st, keys, at, quiet); err != nil {
		return err
	}
	if err := st.SaveCode(ctx, "ana@example.com", s.hashCode("123456"), at.Add(s.cfg.OTPTTL)); err != nil {
		return err
	}
	newChallengeGuard(st, s.now).use(ctx, []byte("challenge"))
	return nil
}

// DataForms are the other values that the server makes and stores, for
// fixed input.
func DataForms(at time.Time) map[string]string {
	s := dataFormatServer(nil, at)
	return map[string]string{
		"day of a wrong code":              s.codeDay(at),
		"week of an access summary":        s.summaryWeek(at),
		"hash of a feed's addresses":       feedSetHash([]string{"ana@example.com", "bo@example.com"}),
		"key of passkey setup attempts":    passkeySetupAttemptKey("ana@example.com"),
		"key of a suspended address":       standingKey(" Ana+tag@Example.com "),
		"cutoff key for everyone":          everyoneKey,
		"cutoff key for a restore":         restoreKey,
		"cutoff key for a change of lists": groupsKey,
	}
}

// DataAnswers are the answers to a few fixed questions about how the server
// reads what is stored, asked of st, an empty database.
func DataAnswers(ctx context.Context, st *store.SQLite, at time.Time) (map[string]string, error) {
	s := dataFormatServer(st, at)
	out := map[string]string{}
	answer := func(question string, yes bool) {
		out[question] = "no"
		if yes {
			out[question] = "yes"
		}
	}
	const ana = "ana@example.com"
	past, later, never := at.Add(-time.Hour), at.Add(time.Hour), time.Time{}

	role := func(until time.Time) bool {
		return roles.MaySignIn(roles.Manifest{}, ana, nil,
			[]store.RoleAssignment{{App: "rota", Role: "user", Kind: store.AssignPerson, Ref: ana, Until: until}}, roles.Env{Now: at})
	}
	answer("a role with an end date of zero is in force", role(never))
	answer("a role is in force at its end date", role(at))
	answer("a role is in force before its end date", role(later))

	inv := store.Invitation{ExpiresAt: later}
	answer("an invitation with zero acceptance and withdrawal dates is open", inv.Open(at))
	inv.Undelivered = true
	answer("an undelivered invitation is open", inv.Open(at))
	answer("an invitation is open at its expiry", store.Invitation{ExpiresAt: at}.Open(at))

	live := func(expires time.Time) bool {
		return s.sessionLive(&store.Session{Kind: session.KindMember, SignedIn: past, Renewed: past, TTL: 12 * time.Hour, Expires: expires}, at)
	}
	answer("a session is live before its expiry", live(later))
	answer("a session is live at its expiry", live(at))
	answer("a session is live with an expiry of zero", live(time.Unix(0, 0)))
	id := identityOf(&store.Session{PasskeyVerified: true, TTL: time.Minute})
	answer("a session with passkey zero counts as made with a verified passkey", id.PKV)
	answer("a session's lifetime is in seconds", id.TTL == 60)

	if err := st.SuspendAccess(ctx, standingKey("ana+tag@example.com"), "bo@example.com", at); err != nil {
		return nil, err
	}
	for q, address := range map[string]string{
		"a suspension applies to the plain address":          ana,
		"a suspension applies to another tag of it":          "ana+other@example.com",
		"a suspension applies to an address in ADMIN_EMAILS": "admin@example.com",
	} {
		if address == "admin@example.com" {
			if err := st.SuspendAccess(ctx, address, "bo@example.com", at); err != nil {
				return nil, err
			}
		}
		on, err := s.suspendedNow(ctx, address)
		if err != nil {
			return nil, err
		}
		answer(q, on)
	}

	if err := st.EndSessionsBefore(ctx, ana, later); err != nil {
		return nil, err
	}
	l, err := loadSessions(ctx, st, at)
	if err != nil {
		return nil, err
	}
	answer("a cutoff in the future is brought back to now", l.cutoffs[ana] == at.Unix())

	for _, c := range []struct {
		question string
		expires  time.Time
	}{{"an emailed code is accepted at its expiry", at}, {"an emailed code is accepted a second after its expiry", at.Add(-time.Second)}} {
		if err := st.SaveCode(ctx, ana, s.hashCode("123456"), c.expires); err != nil {
			return nil, err
		}
		res, _, err := st.ConsumeCode(ctx, ana, "192.0.2.1", s.hashCode("123456"), 5, 10, s.codeDay(at), 20, 100, at)
		if err != nil {
			return nil, err
		}
		answer(c.question, res == store.ConsumeOK)
	}

	g := newChallengeGuard(st, s.now)
	answer("a new passkey challenge is accepted", g.use(ctx, []byte("challenge")))
	answer("a used passkey challenge is accepted", newChallengeGuard(st, s.now).use(ctx, []byte("challenge")))

	if err := st.SetTOTPSecret(ctx, ana, "secret"); err != nil {
		return nil, err
	}
	for _, c := range []struct {
		question string
		step     int64
	}{{"an authenticator step is accepted after a last step of zero", 10}, {"the last authenticator step is accepted again", 10}, {"an earlier authenticator step is accepted", 9}, {"a later authenticator step is accepted", 11}} {
		ok, _, err := st.UseTOTPStep(ctx, ana, "secret", c.step, 100)
		if err != nil {
			return nil, err
		}
		answer(c.question, ok)
	}

	for _, name := range []string{"outer", "inner"} {
		if err := st.CreateGroupOfKind(ctx, name, name, store.GroupKindList); err != nil {
			return nil, err
		}
	}
	if _, err := st.AddGroupMembers(ctx, "inner", []string{ana}); err != nil {
		return nil, err
	}
	if err := st.AddGroupInclude(ctx, "outer", "inner"); err != nil {
		return nil, err
	}
	members, _, err := st.GroupMembersResolved(ctx, "outer")
	if err != nil {
		return nil, err
	}
	of, err := st.GroupsForEmail(ctx, ana)
	if err != nil {
		return nil, err
	}
	answer("a member of an included list is on the list that includes it", len(members) == 1 && len(of) == 2)
	return out, nil
}
