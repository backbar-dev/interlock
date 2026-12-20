// Package session implements the gateway's cookies. The login session cookie
// carries a random token, and the gateway keeps the session itself; short-lived
// HMAC-signed "state" and "pending" cookies carry the in-progress login (which
// email, where to return to, and whether an admin still owes a TOTP step).
// Nothing here touches a database.
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Cookie names. These are the base names: under TLS each is set under a
// prefixed name (HostCookie; SharedCookie for the sign-out mark alone).
const (
	// SessionCookie is the session cookie's base name. Under TLS it is set
	// as __Host-backbar-session (SessionName): a host-only cookie, with no
	// Domain, at the sign-in host and at each app address alike (A10.3).
	SessionCookie = "backbar-session"
	// HandoffCookie carries a hand-off in progress on an app address
	// (StartHandoff). Under TLS it is __Host-backbar-state.
	HandoffCookie = "backbar-state"
	StateCookie   = "vps_auth_state"
	OfferCookie   = "vps_auth_bg_offer"
	CSRFCookie    = "vps_auth_csrf"
	// The challenge for a passkey sign-in, and for adding a passkey. Two
	// cookies, so a sign-in page open in one tab does not spoil the passkeys
	// page in another.
	PasskeyLoginCookie = "vps_auth_pk_login"
	PasskeyRegCookie   = "vps_auth_pk_reg"
)

// ErrInvalid is returned when a token fails signature or structural checks.
var ErrInvalid = errors.New("session: invalid token")

var b64 = base64.RawURLEncoding

// Signer produces and verifies HMAC-SHA256 signed tokens of the form
// base64(payload).base64(mac).
type Signer struct{ secret []byte }

// NewSigner returns a Signer using the given secret.
func NewSigner(secret []byte) Signer { return Signer{secret: secret} }

// Sign returns a signed token for payload.
func (s Signer) Sign(payload []byte) string {
	mac := s.mac(payload)
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(mac)
}

// Verify checks a token's signature and returns its payload.
func (s Signer) Verify(token string) ([]byte, error) {
	dot := -1
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return nil, ErrInvalid
	}
	payload, err := b64.DecodeString(token[:dot])
	if err != nil {
		return nil, ErrInvalid
	}
	gotMAC, err := b64.DecodeString(token[dot+1:])
	if err != nil {
		return nil, ErrInvalid
	}
	wantMAC := s.mac(payload)
	if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		return nil, ErrInvalid
	}
	return payload, nil
}

func (s Signer) mac(payload []byte) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write(payload)
	return h.Sum(nil)
}

// envelope wraps an arbitrary payload with an absolute expiry and the purpose
// it was minted for. Every cookie this package issues is signed with the same
// key, so without Typ a token minted for one purpose would verify as any
// other: the login-progress state cookie (set for anyone who merely requests a
// code) decoded as an Identity, yielding the claimed email with no groups and a
// zero issue time, which the renewal path would then turn into a real session.
// decode refuses a token whose Typ is not the one the caller expects, and a
// token with no Typ at all (minted before this field existed).
type envelope struct {
	Typ  string          `json:"typ"`
	Exp  int64           `json:"exp"`
	Data json.RawMessage `json:"data"`
}

// Token purposes. Each cookie reads and writes exactly one of these.
const (
	typSession = "session"
	typState   = "state"
	typOffer   = "offer"
	typCSRF    = "csrf"
	typSignOut = "sign-out"
	typPKLogin = "pk_login"
	typPKReg   = "pk_reg"
)

// Session kinds. The empty string is a normal email-OTP login; KindBreakGlass
// marks a session granted by scanning a break-glass QR code; KindGuest marks an
// email-OTP or passkey login for an address that is not staff and holds no app
// role, on the host of an app whose User role is held by guests. A guest
// renews like a normal session, but is admitted only by app roles held by
// guests and is never an admin.
// KindMember marks an email-OTP login for an address that is not staff but
// may sign in because it holds an app role, or has just accepted an
// invitation: a role guard decides it by its roles like any person's.
// KindSmoke marks the deploy check's session (the server's smoke.go): it
// names no address, is refused at every guard, is never renewed, and no page
// sees it.
const (
	KindBreakGlass = "break_glass"
	KindGuest      = "guest"
	KindMember     = "member"
	KindSmoke      = "smoke"
)

// Identity is the authenticated principal of a session, as the gateway keeps
// it.
type Identity struct {
	Email  string `json:"email"`
	Groups string `json:"groups"`
	Iat    int64  `json:"iat"`
	// Kind distinguishes break-glass sessions, which must not be renewed, and
	// guest sessions, which renew but keep their kind.
	Kind string `json:"kind,omitempty"`
	// TTL is the session's chosen lifetime in seconds, so a renewal re-issues
	// with the same lifetime (e.g. a 30-day "remember me" session).
	TTL int64 `json:"ttl,omitempty"`
	// TOTP records that the admin second factor was satisfied when this session
	// was minted. It lets /verify (and the admin UI gate) re-challenge an admin
	// whose session predates TOTP being enabled, or who was promoted to admin
	// after signing in: such a session carries totp=false and must complete the
	// TOTP step before it is honoured for admin access.
	TOTP bool `json:"totp,omitempty"`
	// PK is the ID of the passkey this session was started with, zero for any
	// other sign-in. Removing the passkey ends the session.
	PK int64 `json:"pk,omitempty"`
	// Auth is when the person actually signed in (Unix seconds). Iat moves
	// forward at every renewal; Auth does not, so it says how recently the
	// person proved who they are. Adding a passkey requires a recent one.
	// Zero in a session minted before this field existed.
	Auth int64 `json:"auth,omitempty"`
	// Card is the break-glass card whose scan granted this session, zero for
	// any other kind. Revoking or re-minting the card ends the session.
	Card int64 `json:"card,omitempty"`
	// Step is when an administrator last passed the second step (an
	// authenticator code, or a passkey that stands in for one), in Unix
	// seconds. The admin tier lasts a fixed time from it, however long the
	// session itself lasts. Zero with TOTP set means a session from before
	// this field existed; its sign-in time stands in.
	Step int64 `json:"step,omitempty"`
	// StaffStep is the time of a staff authenticator proof on a health
	// server. Only the server-side session row can supply this value.
	StaffStep int64 `json:"-"`
	// SID is the gateway's ID for the session. It is never in a cookie.
	SID int64 `json:"-"`
	// PKV records that PK is a verified passkey: one added with an
	// administrator's setup code. It comes from the session's row, which
	// is written from the passkey's own row at sign-in. It is never in a
	// cookie, so no request can set it.
	PKV bool `json:"-"`
	// CardCode is, while a card's session is being started, the hash of the
	// code that was scanned, so a card replaced meanwhile grants nothing. It
	// is never stored or in a cookie.
	CardCode string `json:"-"`
}

// PasskeyChallenge is the random challenge for one passkey ceremony. For
// adding a passkey it is bound to the signed-in person's address, so it
// cannot be completed under another session.
type PasskeyChallenge struct {
	Challenge []byte `json:"c"`
	Email     string `json:"e,omitempty"`
	// Handle is the account ID given to the phone when adding a passkey.
	Handle []byte `json:"h,omitempty"`
	// Confirmed records that an administrator entered an authenticator code
	// before this challenge was minted, so the passkey may be added although
	// the sign-in is not recent.
	Confirmed bool `json:"ok,omitempty"`
	// Setup is the hash of the administrator's setup code the person
	// entered before this challenge was minted, empty for none. The
	// passkey is stored as verified only if that code is still the
	// person's current code when it is stored, and storing spends it.
	Setup string `json:"sc,omitempty"`
	// Computer records that the challenge was minted for a computer, whose
	// passkey must be held by the computer itself.
	Computer bool `json:"pc,omitempty"`
	// Minted is when the challenge was minted (Unix seconds), set by
	// SetPasskeyChallenge, so that a challenge minted before a restore of
	// the database can be refused (internal/restoreguard).
	Minted int64 `json:"t,omitempty"`
}

// State is the short-lived login progress carried between /request and
// /verify-code.
type State struct {
	Email    string `json:"email"`
	Redirect string `json:"rd"`
	Remember bool   `json:"rem,omitempty"`
	// Invite names the invitation a code accepts, when the code was sent from
	// an invitation's page.
	Invite int64 `json:"inv,omitempty"`
	// Sent is when this browser last asked for a code (Unix seconds). The
	// code page counts the resend wait from it, never from the stored code,
	// which another browser asking for the same address may have replaced.
	Sent int64 `json:"sent,omitempty"`
	// Handoff, in a demonstration build, is the nonce of this sign-in's
	// throwaway delivery, minted with it, so that only the browser that
	// chose the account reads the delivery's message or signs in with its
	// code. Empty otherwise.
	Handoff string `json:"ho,omitempty"`
}

// Offer records a scanned-but-not-yet-activated break-glass card, held while an
// already-signed-in user is redirected to the resource on their normal session
// first. If that identity is denied, the denial page uses the offer to grant
// emergency access in one tap without a re-scan. It carries the code's id (the
// grant re-looks it up, re-checks it is still active, and re-derives the redirect
// from the card), never the raw token and never the group.
type Offer struct {
	CodeID int64  `json:"cid"`
	Label  string `json:"lbl"`
	// Gen identifies the card's code when it was scanned, so an offer from
	// before a re-mint cannot be activated after it.
	Gen string `json:"gen,omitempty"`
}

// Manager issues and reads the typed cookies.
type Manager struct {
	signer       Signer
	ttl          time.Duration
	renew        time.Duration
	cookieDomain string
	secure       bool
	// Subject names the request's session, which a CSRF token is bound to
	// (the gateway names its row); "" when there is none. The gateway sets it, since
	// only the gateway can look a session up.
	Subject func(r *http.Request, now time.Time) string
}

// NewManager builds a Manager. secure controls the cookie Secure attribute
// (true in production behind TLS).
func NewManager(secret []byte, ttl, renew time.Duration, cookieDomain string, secure bool) *Manager {
	return &Manager{
		signer:       NewSigner(secret),
		ttl:          ttl,
		renew:        renew,
		cookieDomain: cookieDomain,
		secure:       secure,
	}
}

func (m *Manager) encode(typ string, v any, exp time.Time) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	env, err := json.Marshal(envelope{Typ: typ, Exp: exp.Unix(), Data: data})
	if err != nil {
		return "", err
	}
	return m.signer.Sign(env), nil
}

func (m *Manager) decode(typ string, token string, now time.Time, v any) error {
	_, err := m.decodeExp(typ, token, now, v)
	return err
}

// decodeExp is decode, also returning the token's expiry.
func (m *Manager) decodeExp(typ string, token string, now time.Time, v any) (time.Time, error) {
	raw, err := m.signer.Verify(token)
	if err != nil {
		return time.Time{}, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return time.Time{}, ErrInvalid
	}
	if env.Typ == "" || env.Typ != typ {
		return time.Time{}, ErrInvalid // wrong purpose, or a legacy untyped token
	}
	if now.Unix() > env.Exp {
		return time.Time{}, ErrInvalid
	}
	if err := json.Unmarshal(env.Data, v); err != nil {
		return time.Time{}, ErrInvalid
	}
	return time.Unix(env.Exp, 0), nil
}

// HostCookie is the name a host-only cookie is set under. Under TLS it
// carries the __Host- prefix, which a browser accepts only from this host,
// Secure, with no Domain and Path=/, so a sibling app on the domain can
// neither plant the cookie nor shadow it with a Domain cookie of the same
// name. Without TLS (development) the prefix would make the browser refuse
// the cookie, so it is left off.
func HostCookie(secure bool, base string) string {
	if secure {
		return "__Host-" + base
	}
	return base
}

// SharedCookie is the name a cookie shared with the apps' hosts is set
// under: only the sign-out mark, which carries the cookie domain and so
// cannot take __Host-. It is never a session cookie. Under TLS it carries the __Secure-
// prefix, which a browser accepts only on a Secure cookie set from an HTTPS
// page, so a page served without TLS anywhere on the cookie domain, or a
// network attacker who answers for one, can neither plant nor overwrite it.
// A sibling app served over TLS still can: the prefix does not stop it. Without
// TLS (development) the prefix would make the browser refuse the cookie, so
// it is left off.
func SharedCookie(secure bool, base string) string {
	if secure {
		return "__Secure-" + base
	}
	return base
}

// SetHostCookie writes a host-only cookie: Path=/, no Domain, HttpOnly, and
// Secure under TLS, with the name from HostCookie. A maxAge below zero
// deletes it. Every host-only cookie the gateway writes goes through here.
func SetHostCookie(w http.ResponseWriter, secure bool, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   secure,
		HttpOnly: true,
		SameSite: sameSite,
	})
}

// setHostCookie writes one of the Manager's host-only cookies for ttl.
func (m *Manager) setHostCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	SetHostCookie(w, m.secure, name, value, int(ttl.Seconds()), http.SameSiteLaxMode)
}

// clearHostCookie deletes one of the Manager's host-only cookies.
func (m *Manager) clearHostCookie(w http.ResponseWriter, name string) {
	SetHostCookie(w, m.secure, name, "", -1, http.SameSiteLaxMode)
}

// writeSessionCookie writes the session cookie for the host that answers:
// Path=/, no Domain, HttpOnly, SameSite=Lax, and Secure under TLS. A maxAge
// below zero deletes it. No session cookie is ever set with a Domain, so a
// cookie that a page's script sets on the parent domain is never read as a
// session: under TLS the browser refuses a __Host- cookie that names one.
// A live cookie also carries Priority=High (A10.3), so that a browser short
// of room for cookies evicts an app's own before the session; net/http has
// no field for it, so it is written onto the end.
func (m *Manager) writeSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	c := &http.Cookie{Name: m.SessionName(), Value: value, Path: "/", MaxAge: maxAge, Secure: m.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	line := c.String()
	if line == "" {
		return
	}
	if maxAge >= 0 {
		line += "; Priority=High"
	}
	w.Header().Add("Set-Cookie", line)
}

// --- Session ---

// The session cookie carries a random token, and the gateway keeps the
// session itself (internal/server/sessions.go).

// NewToken returns a fresh random session token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// TokenHash is what the gateway stores for a token.
func TokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// SessionName is the name the session cookie is set under: SessionCookie
// with the __Host- prefix under TLS (HostCookie).
func (m *Manager) SessionName() string {
	return HostCookie(m.secure, SessionCookie)
}

// SessionToken returns the request's session cookie value.
//
// The cookie is host-only, so the browser sends the sign-in host's cookie to
// the sign-in host and each app address's cookie to that address alone. A
// request that carries the name more than once, or carries it with white
// space around the name, which a browser never sends, is no session at all:
// the request fails closed and the person signs in again, rather than the
// gateway guessing which cookie to honour. A name in another case, such as
// __host-backbar-session, is another cookie, and is neither read nor
// counted (exactCookie).
func (m *Manager) SessionToken(r *http.Request) (string, bool) {
	v, ok := exactCookie(r, m.SessionName())
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// HasOneSessionCookie reports whether the request carries exactly one
// session cookie, whatever its value.
func (m *Manager) HasOneSessionCookie(r *http.Request) bool {
	_, ok := exactCookie(r, m.SessionName())
	return ok
}

// exactCookie returns the value of the one cookie in r whose name is exactly
// name, comparing with case, and reports whether there was exactly one and
// no near spelling of it. A near spelling is the name with white space
// before the "=" or a pair with no "=" at all: Go's own parser trims such a
// name, and a proxy rule that strips the cookie may not, so the two would
// disagree about which cookie the request carries. Every Cookie line is
// read.
func exactCookie(r *http.Request, name string) (string, bool) {
	var value string
	n, near := 0, false
	for _, line := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimLeft(part, " \t")
			k, v, ok := strings.Cut(part, "=")
			switch {
			case ok && k == name:
				if n == 0 {
					value = v
				}
				n++
			case strings.TrimSpace(k) == name:
				near = true
			}
		}
	}
	return value, n == 1 && !near
}

// SetSession writes the session cookie, to last until expires. A session
// cookie already written to this response is replaced, so a response never
// carries two.
func (m *Manager) SetSession(w http.ResponseWriter, token string, expires, now time.Time) {
	m.dropSessionCookies(w)
	m.writeSessionCookie(w, token, int(expires.Sub(now).Seconds()))
}

// dropSessionCookies takes every session cookie out of the response.
func (m *Manager) dropSessionCookies(w http.ResponseWriter) {
	name := m.SessionName() + "="
	dropCookies(w, func(v string) bool { return strings.HasPrefix(v, name) })
}

// dropCookies takes out of the response every Set-Cookie line drop reports.
func dropCookies(w http.ResponseWriter, drop func(string) bool) {
	h := w.Header()
	kept := h.Values("Set-Cookie")[:0:0]
	for _, v := range h.Values("Set-Cookie") {
		if !drop(v) {
			kept = append(kept, v)
		}
	}
	h.Del("Set-Cookie")
	for _, v := range kept {
		h.Add("Set-Cookie", v)
	}
}

// NeedsRenew reports whether a session is past its sliding-renewal threshold.
// Break-glass sessions are never renewed: they must expire at their short,
// absolute lifetime rather than being silently extended.
func (m *Manager) NeedsRenew(id *Identity, now time.Time) bool {
	if id.Kind == KindBreakGlass || id.Kind == KindSmoke {
		return false
	}
	return now.Unix() > id.Iat+int64(m.renew.Seconds())
}

// SessionTTL returns the lifetime to renew an identity with: its stored TTL if
// present, else the manager default.
func (m *Manager) SessionTTL(id *Identity) time.Duration {
	if id.TTL > 0 {
		return time.Duration(id.TTL) * time.Second
	}
	return m.ttl
}

// DefaultTTL is the lifetime of a session that does not choose another.
func (m *Manager) DefaultTTL() time.Duration { return m.ttl }

// SignedOutCookie marks, for the sites on the cookie domain, the moment this
// browser signed out. A static site reads it from document.cookie and deletes
// what it saved for a reader before that moment: staff pages kept for offline
// use and the list of pages recently viewed. It carries only the time. Under
// TLS it is set as __Secure-vps_signed_out (SharedCookie).
const SignedOutCookie = "vps_signed_out"

// SignedOutTTL is how long the mark lasts: as long as a site keeps a saved
// staff page, so a site first visited weeks after the sign-out still sees it.
const SignedOutTTL = 30 * 24 * time.Hour

// MarkSignedOut sets the sign-out mark. Unlike every other cookie the gateway
// sets, it is not HttpOnly, because the page's own script must read it; it
// names nobody, so a script that reads it learns only when this browser last
// signed out.
//
// Transitional, to be removed after 30 June 2027: under TLS the mark is also
// set under its old name, with the same value, because the sites read only
// that name until they are rebuilt to read both. Remove the old name once
// every site reads the new one, and not before that date.
func (m *Manager) MarkSignedOut(w http.ResponseWriter, now time.Time) {
	m.writeMark(w, SharedCookie(m.secure, SignedOutCookie), now)
	if m.secure {
		m.writeMark(w, SignedOutCookie, now)
	}
}

func (m *Manager) writeMark(w http.ResponseWriter, name string, now time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    strconv.FormatInt(now.Unix(), 10),
		Path:     "/",
		Domain:   m.cookieDomain,
		MaxAge:   int(SignedOutTTL.Seconds()),
		Secure:   m.secure,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	})
}

// LatestSignedOut returns the latest sign-out mark the request carries, under
// either name, as Unix seconds, or zero when it carries none that parses.
// Any host on the cookie domain can set one, so the latest wins, as at the
// sites.
func (m *Manager) LatestSignedOut(r *http.Request) int64 {
	var latest int64
	for _, c := range r.Cookies() {
		if c.Name != SignedOutCookie && c.Name != SharedCookie(m.secure, SignedOutCookie) {
			continue
		}
		if v, err := strconv.ParseInt(c.Value, 10, 64); err == nil && v > latest {
			latest = v
		}
	}
	return latest
}

// ClearSession expires the session cookie of the host that answers, in
// place of any session cookie already written to this response.
func (m *Manager) ClearSession(w http.ResponseWriter) {
	m.dropSessionCookies(w)
	m.writeSessionCookie(w, "", -1)
}
