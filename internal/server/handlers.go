package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// handleRoot handles a bare hit to the auth host. An already-signed-in visitor
// (no app destination — they just typed the host) is sent to the signed-in
// /welcome landing rather than the login form, which would be confusing to show
// to someone already authenticated; everyone else goes to /login. Anything other
// than "/" is a 404.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if _, ok := s.readSession(r, s.now()); ok {
		http.Redirect(w, r, "/welcome", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// requireSameOrigin refuses a login-flow POST that a browser reports as coming
// from another origin, and writes the refusal. The sign-in forms carry no CSRF
// token (there is no session to bind one to), and SameSite=Lax does not help
// against a sibling host on the same site. Session cookies are host-only,
// but a sibling could drive the browser through /request and /verify-code
// with a code the app's operator requested for an address of their choosing,
// leaving that browser signed in as someone else. Browsers send Origin on every
// cross-origin form POST and Sec-Fetch-Site on every request, so a value that
// is not this host is refused; a request carrying neither header (an old client,
// a script) is let through, since those are not the browsers this protects.
//
// Origin: null is NOT a foreign origin. Under the sign-in page's no-referrer
// policy, browsers (mobile Safari, Chrome and Firefox consistently) serialise
// the Origin of a same-origin navigation POST as the literal "null" rather than
// omitting it, so the literal must fall through to the Sec-Fetch-Site test,
// which is the reliable signal: same-origin and none pass, same-site and
// cross-site are refused. A sibling host's form post still arrives as
// same-site, so the protection holds. Refusing "null" took every mobile
// sign-in down on 2026-10-11.
//
// Accepted residual: a browser that sends Origin: null but no Sec-Fetch-Site
// at all (Safari and iOS WebKit up to 16.3, older WebViews) passes a
// cross-site top-level POST from a no-referrer page. Sign-out requires positive evidence
// or a session-bound token on the sign-in host. Against /request it lands the visitor
// on a code page for the poster's address; /verify-code and /totp cannot
// complete because the host-only SameSite=Lax state and pending cookies are
// not sent on a cross-site POST in any browser that enforces SameSite.
//
// The sign-in forms themselves use requireSignInOrigin, which applies this
// test but sends a browser that is already signed in on instead of refusing
// it (the Back button after a sign-in).
func (s *Server) requireSameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if postOrigin(r, s.publicOrigin()) != foreignPost {
		return true
	}
	s.refuseCrossOrigin(w, r)
	return false
}

// A browser can positively identify the posting page, omit both signals,
// or report a different origin. A conflicting header always wins.
type originEvidence uint8

const (
	foreignPost originEvidence = iota
	unconfirmedPost
	sameOriginPost
)

func postOrigin(r *http.Request, want string) originEvidence {
	if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 {
		return foreignPost
	}
	origin := r.Header.Get("Origin")
	known := origin != "" && origin != "null"
	if known && !strings.EqualFold(strings.TrimRight(origin, "/"), want) {
		return foreignPost
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return sameOriginPost
	case "":
		if known {
			return sameOriginPost
		}
	case "none":
	default:
		return foreignPost
	}
	return unconfirmedPost
}

// requireSignInOrigin is requireSameOrigin for the sign-in forms (/request,
// /verify-code, /totp, /passkey/login), with one difference: a browser that
// already holds a session is sent on to onward(session) (onwardPages) instead
// of being shown the refusal. The form is never acted on either way.
//
// This is the Back button. Once a sign-in ends on an app, the entry before it
// in the tab's history is the result of a sign-in POST, and going Back
// re-sends that POST. WebKit builds the re-sent request's Origin from the
// history entry's referrer, which the sign-in page's no-referrer policy left
// empty, so it is "null"; and it computes Sec-Fetch-Site against the page
// being left, the app, so it is "same-site". That is exactly the shape of a
// sibling host's forged post, and was refused with "Please start from the
// sign-in page" (iPhone Safari). The two cannot be told
// apart by their headers, so they are told apart by what is done: nothing
// is posted, issued or changed, and a signed-in browser is only sent where
// a signed-in browser could go anyway.
//
// A break-glass card's session is shown the refusal as before: a card never
// signs in through these forms, so a re-sent form in its browser was not
// its own sign-in.
func (s *Server) requireSignInOrigin(w http.ResponseWriter, r *http.Request, onward func(*session.Identity) string) bool {
	if postOrigin(r, s.publicOrigin()) != foreignPost {
		return true
	}
	if id, ok := s.readSession(r, s.now()); ok && id.Kind != session.KindBreakGlass {
		http.Redirect(w, r, onward(id), http.StatusSeeOther)
		return false
	}
	s.refuseCrossOrigin(w, r)
	return false
}

// signInRD is the destination a sign-in form carried, from the posted field
// or else the query, validated as handleLogin validates it ("" when unusable).
// It is read only to send a signed-in browser on (requireSignInOrigin).
func (s *Server) signInRD(r *http.Request) string {
	rd := r.PostFormValue("rd")
	if rd == "" {
		rd = r.URL.Query().Get("rd")
	}
	return authz.SafeRedirect(rd, s.cfg.Domain, "")
}

// onwardFromSignIn is where a signed-in browser re-sending a sign-in form is
// sent: the form's destination when the gateway serves it, else the
// signed-in landing page (loginRedirect).
func (s *Server) onwardFromSignIn(r *http.Request) func(*session.Identity) string {
	return func(*session.Identity) string { return s.loginRedirect(s.signInRD(r)) }
}

// publicOrigin is the gateway's own origin (originOf AUTH_PUBLIC_URL), the
// only origin the sign-in forms are served from. The origin check, the
// passkey check, the pages' script sources and the admin pages' policy all
// use this one value.
func (s *Server) publicOrigin() string { return s.origin }

// originOf is scheme://host[:port] of AUTH_PUBLIC_URL, written as a browser
// writes an Origin, or empty when config.ValidPublicURL refuses the URL: one
// that is not http or https, has no host, or has a wildcard, a user name or a
// character that would end a source of the Content-Security-Policy.
func originOf(public string) string {
	u, err := url.Parse(public)
	if err != nil || config.ValidPublicURL(public) != nil {
		return ""
	}
	return browserOrigin(u)
}

// browserOrigin formats an already validated URL for the browser.
func browserOrigin(u *url.URL) string {
	// A browser's Origin omits the scheme's default port, so an explicit
	// ":443" or ":80" in AUTH_PUBLIC_URL must not make every sign-in post
	// look cross-origin.
	host := u.Host
	if p := u.Port(); p != "" && browserPort(u) == "" {
		host = strings.TrimSuffix(u.Host, ":"+p) // keeps an IPv6 literal's brackets
	}
	// Lower case, as a browser writes an origin: the passkey check compares
	// origins exactly, so a capital in AUTH_PUBLIC_URL would otherwise refuse
	// every passkey.
	return strings.ToLower(u.Scheme + "://" + host)
}

func (s *Server) refuseCrossOrigin(w http.ResponseWriter, r *http.Request) {
	s.logCrossOrigin(refusedOrigin, r)
	s.render(w, http.StatusForbidden, "message", pageData{
		Title:   "Please start from the sign-in page",
		Message: "This request did not come from the sign-in page, so it has not been acted on. Open the sign-in page and try again.",
	})
}

// logCrossOrigin logs, as kind, a post refused for its origin: the route,
// and the Origin and Sec-Fetch-Site the browser sent.
func (s *Server) logCrossOrigin(kind string, r *http.Request) {
	s.logRefusal(kind, r, "a post from another origin", "route", route(r), "origin", r.Header.Get("Origin"), "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
}

// servedTarget validates rawURL as a post-login destination the gateway can
// actually serve: an absolute https URL on a SUBDOMAIN of the server domain.
// The bare apex is rejected by default — this gateway usually serves
// subdomains (auth.<domain>, app.<domain>), and a bare apex commonly has no
// TLS certificate, so sending a freshly signed-in user there strands them on
// a browser security error. Deployments whose apex IS a real gated site opt
// in with ALLOW_APEX_REDIRECT=true. Returns the normalised URL and true when
// usable.
func (s *Server) servedTarget(rawURL string) (string, bool) {
	target, ok := authz.ValidateRedirect(rawURL, s.cfg.Domain)
	if !ok {
		return "", false
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", false
	}
	if !s.cfg.AllowApexRedirect &&
		strings.EqualFold(u.Hostname(), strings.TrimPrefix(s.cfg.Domain, ".")) {
		return "", false // bare apex: not a host this gateway serves
	}
	// Only this server's own addresses (A10.3): the sign-in host, an app's
	// address in the manifest, or the apex when it is allowed, each on the
	// sign-in host's own port.
	host := strings.ToLower(u.Hostname())
	apex := s.cfg.AllowApexRedirect && host == strings.ToLower(strings.TrimPrefix(s.cfg.Domain, "."))
	if (host != s.authHost() && !s.isAppHost(host) && !apex) || browserPort(u) != s.authPort() {
		return "", false
	}
	return target, true
}

// loginRedirect is where to send a user after a successful login or break-glass
// grant: the requested destination when it is a servable subdomain URL, otherwise
// the auth host's own signed-in page — which always has a valid certificate,
// since it just served the login page. This makes a missing or misconfigured
// destination land safely instead of on a TLS error.
func (s *Server) loginRedirect(rd string) string {
	// An invitation's code step ends on the auth host's own page for it.
	if strings.HasPrefix(rd, s.cfg.PublicURL+inviteDonePath) {
		return rd
	}
	if target, ok := s.servedTarget(rd); ok {
		return s.viaHandoff(target)
	}
	return s.cfg.PublicURL + "/welcome"
}

// authHost is the gateway's own host, from AUTH_PUBLIC_URL.
func (s *Server) authHost() string { return hostOf(s.cfg.PublicURL) }

// hostOf is a URL's host, in lower case, without a port.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// computeGroups returns a session's comma-separated groups for an email: the
// base role plus the lists the address belongs to, less any staff-only list for
// an outsider.
func (s *Server) computeGroups(ctx context.Context, emailAddr, role string) string {
	dbGroups, err := s.store.GroupsForEmail(ctx, emailAddr)
	if err != nil {
		slog.Error("groups", "email", logValue(emailAddr), "err", logErr(err))
	}
	return authz.BuildGroups(role, s.withoutStaffOnlyListsForOutsider(ctx, emailAddr, role, dbGroups))
}

// loginURL is the login page, carrying rd when there is one so the person
// returns to the app they came from after signing in.
func (s *Server) loginURL(rd string) string {
	if rd == "" {
		return s.cfg.PublicURL + "/login"
	}
	return s.cfg.PublicURL + "/login?rd=" + url.QueryEscape(rd)
}

const sessionOptionsPath = "/account/session"

// sessionOptionsURL is the sign-out confirmation page, carrying rd so that after signing
// out the person lands on the login page for the app they were trying to reach.
func (s *Server) sessionOptionsURL(rd string) string {
	if rd == "" {
		return s.cfg.PublicURL + sessionOptionsPath
	}
	return s.cfg.PublicURL + sessionOptionsPath + "?rd=" + url.QueryEscape(rd)
}

// handleFormerLogout answers a link to the former /logout, which older apps
// still have. It goes to the page that asks before signing out, with the
// return address that page would accept, and changes no session.
func (s *Server) handleFormerLogout(w http.ResponseWriter, r *http.Request) {
	rd := authz.SafeRedirect(r.URL.Query().Get("rd"), s.cfg.Domain, "")
	http.Redirect(w, r, s.sessionOptionsURL(rd), http.StatusSeeOther)
}

// handleSessionOptions shows the sign-in host's session options. Opening
// the page changes no session. The form carries a validated return address
// back to the sign-in page so a visitor can switch accounts.
func (s *Server) handleSessionOptions(w http.ResponseWriter, r *http.Request) {
	rd := authz.SafeRedirect(r.URL.Query().Get("rd"), s.cfg.Domain, "")
	id, ok := s.readSession(r, s.now())
	if !ok {
		http.Redirect(w, r, s.loginURL(rd), http.StatusFound)
		return
	}
	data := pageData{Redirect: rd, CSRF: s.signOutToken(w, r), SignOutHere: "Sign out on this device"}
	if id.Kind == session.KindBreakGlass {
		data.BreakGlass = true
		data.Identity = strings.TrimPrefix(id.Email, "breakglass:")
	} else {
		data.Identity = id.Email
	}
	s.render(w, http.StatusOK, "session_options", data)
}

// The page shown when the gateway could not end the session being signed
// out (owner's wording, 2026-12-06).
const (
	msgSignOutFailedTitle = "We have not signed you out"
	msgSignOutFailed      = "We have not been able to sign you out. Please try again in a moment."
)

// handleLogout handles the sign-in host's own form after requireSignOutPost.
// Only this host can request sign-out on every device.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	rd := authz.SafeRedirect(r.PostFormValue("rd"), s.cfg.Domain, "")
	// "Sign out on every device" ends every session this person has, here
	// and on any other device, including one someone else may hold. A
	// break-glass session belongs to a card, not a person, and only signs
	// out here.
	now := s.now()
	id, ok := s.readSession(r, now)
	everywhere := allowSignOutEverywhere && ok && r.PostFormValue("everywhere") == "1" && id.Kind != session.KindBreakGlass
	// Signing out on every device needs a recent sign-in (fresh_auth.go).
	// Without one, only this browser is signed out, as by "Sign out", and the
	// sign-in page returns to the sign-out page, where the person can choose
	// every device once signed in again. A browser left signed in behind the
	// sign-in page would look signed out on a shared computer.
	stale := everywhere && !s.recentSignIn(id)
	if everywhere && !stale {
		if err := s.endSessions(r.Context(), id.Email, now); err != nil {
			slog.Error("sign out everywhere", "email", logValue(id.Email), "err", logErr(err))
			s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
			return
		}
		s.recordAuth(r, id.Email, store.AuthEventSessionsEnd, store.AuthOutcomeOK)
	}
	// Signing out ends this session on the gateway, not only in this
	// browser. If the gateway cannot end it, the person is told so and keeps
	// the cookie, with a button to try again, rather than be shown as signed
	// out while the session goes on.
	if ok {
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("sign out", "email", logValue(id.Email), "err", logErr(err))
			// Keep the submitted form usable without setting any cookies.
			token := r.PostFormValue("csrf")
			if !s.sessions.VerifySignOutCSRF(r, token, now) {
				token = ""
			}
			s.render(w, http.StatusServiceUnavailable, "message", pageData{
				Title: msgSignOutFailedTitle, Message: msgSignOutFailed, Redirect: rd, SignOutAgain: true, CSRF: token,
			})
			return
		}
	}
	s.sessions.ClearSession(w)
	// The sites on the cookie domain learn of the sign-out from this mark and
	// delete what they kept on this device for the reader (staff pages saved
	// for offline use, recently viewed). Only the person's own sign-out in
	// this browser sets it.
	// A browser whose session ended elsewhere learns of it when
	// it next presents the ended session (signed_out_mark.go).
	s.sessions.MarkSignedOut(w, now)
	// A pending admin notice belongs to the person signing out; on a shared
	// browser the next admin must not see it.
	s.clearNotice(w)
	if stale {
		http.Redirect(w, r, s.loginURL(s.sessionOptionsURL(rd))+"&why="+whyEverywhere, http.StatusFound)
		return
	}
	http.Redirect(w, r, s.loginURL(rd), http.StatusFound)
}

// handleLogo serves the global branding logo for the public login pages, at
// /logo.img and as the favicon at /favicon.ico. Returns 404 when no logo is
// configured, so a browser shows its default icon rather than an empty one.
func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	logo, mime, v, err := s.siteLogo(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if len(logo) == 0 {
		http.NotFound(w, r)
		return
	}
	// The sign-in pages link the logo as /logo.img?v=<version of its bytes>,
	// so that URL names one exact image and can be cached for a year without a
	// round trip. Any other request (no v, or a v from a replaced logo)
	// revalidates by ETag, so an out-of-date or invented v can never pin a
	// stale logo. The logo is shown to anyone on the public sign-in pages, so
	// shared caches may keep it.
	etag := `"` + v + `"`
	w.Header().Set("ETag", etag)
	if r.URL.Query().Get("v") == v {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	// The image headers go on the 304 too: a browser refreshes its stored
	// copy's headers from a 304, which must not drop the sandbox policy.
	setImageHeaders(w, mime)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(logo)
}

// logoVersion names one exact logo: the first 16 hex digits of its SHA-256.
func logoVersion(logo []byte) string {
	sum := sha256.Sum256(logo)
	return hex.EncodeToString(sum[:8])
}

// writeImage serves stored image bytes (logos, glyphs, QR PNGs). It overrides
// the page CSP with a locked-down, sandboxed policy so that an admin-uploaded
// SVG served inline can never execute script or act as an active document,
// independent of its declared content type.
func writeImage(w http.ResponseWriter, mime string, data []byte) {
	setImageHeaders(w, mime)
	w.Write(data)
}

// svgContentType is the Content-Type an SVG is served with: it is XML text,
// so it names its charset (ASVS V4.1.1).
const svgContentType = "image/svg+xml; charset=utf-8"

// setImageHeaders sets the headers writeImage sends, for a handler that may
// answer 304 instead of writing the bytes.
func setImageHeaders(w http.ResponseWriter, mime string) {
	switch mime {
	case "":
		mime = "application/octet-stream"
	case "image/svg+xml":
		// An SVG is XML text, so it names its charset (ASVS V4.1.1). The
		// stored type stays bare, since the card code reads it.
		mime = svgContentType
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; "+noFraming)
	w.Header().Set("Content-Disposition", "inline")
}

// handleHealthz is a liveness probe. It never touches the mail backend so a
// transient email outage can't fail the container healthcheck.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

// reconstructOriginalURL rebuilds the URL the user was trying to reach from the
// forward_auth headers Caddy sets.
func (s *Server) reconstructOriginalURL(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		proto = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	uri := r.Header.Get("X-Forwarded-Uri")
	if host == "" {
		return s.cfg.DefaultRedirect
	}
	return proto + "://" + host + uri
}

// clientIP returns the connecting client's IP, used as a rate-limit key. Caddy
// is the only host that can reach this service and it APPENDS the real peer
// address as the last X-Forwarded-For element, so the trustworthy value is the
// RIGHTMOST entry. Taking the leftmost would trust a client-supplied value
// (Caddy preserves any inbound X-Forwarded-For), letting an attacker rotate the
// header to mint a fresh "IP" per request and defeat every per-IP limit.
//
// This assumes a single trusted proxy — the scaffold's edge Caddy facing
// clients directly. The auth host's Caddy block also overwrites X-Forwarded-For
// with the true peer as defense-in-depth (see deploy/auth.caddy); if another
// proxy is ever placed in front of Caddy, configure trusted_proxies there.
func clientIP(r *http.Request) string {
	return clientIPFrom(r.Header.Values("X-Forwarded-For"), r.RemoteAddr)
}

// clientIPFrom is clientIP from the request's X-Forwarded-For lines and
// RemoteAddr, so the decision log's writer can work it out off /verify. A
// missing or malformed forwarded value falls back to RemoteAddr, which is
// Caddy's own address: good enough as a rate-limit key or a log value, never
// for a network decision (networkIP).
func clientIPFrom(forwardedFor []string, remoteAddr string) string {
	if ip, ok := forwardedIP(forwardedFor); ok {
		return ip
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// forwardedIP is the address Caddy appended: the last element of the last
// X-Forwarded-For line, when it is a well-formed IP. Reading the last line,
// rather than the first, means a proxy that appends a line of its own
// rather than joining it to the client's still decides. Honouring only a well-formed IP keeps
// an attacker-shaped string from becoming its own rate-limit key.
func forwardedIP(lines []string) (string, bool) {
	if len(lines) == 0 {
		return "", false
	}
	last := lines[len(lines)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	ip := net.ParseIP(strings.TrimSpace(last))
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

// networkIP is the client address for a network decision (NETWORK_RANGES):
// the forwarded address only, or "" when the request carries none that is
// well formed. It never falls back to RemoteAddr, which is Caddy's own
// address and may lie inside a granted private range, so a request without
// a forwarded address can match no network.
func networkIP(r *http.Request) string {
	ip, _ := forwardedIP(r.Header.Values("X-Forwarded-For"))
	return ip
}

// ipv6LimitPrefix is the length of the IPv6 prefix that the per-client
// rate limits and counters are keyed by. A host picks new addresses inside
// its /64 at will, so keying by the whole IPv6 address would give one client
// an unbounded supply of fresh allowances. A /64 is usually one subscriber's,
// but some hosting providers hand their customers single addresses (/128s)
// from one shared /64, and Teredo puts many clients behind one prefix: such
// neighbours share one allowance, as clients behind one IPv4 NAT already do.
// A wider prefix would make more neighbours share one.
const ipv6LimitPrefix = 64

// limitKey is the key that the per-client rate limits and counters use for
// the client address ip (clientIP): an IPv4 address as it is, an
// IPv4-mapped IPv6 address as its IPv4 address, and any other IPv6 address
// as its ipv6LimitPrefix network, such as "2001:db8:1:2::/64". A value that
// is not an address is returned as it is. The full address is still what
// the logs, the audit rows and the Audit page show, and what the listed
// networks and the known-device check compare.
func limitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr.WithZone(""), ipv6LimitPrefix).Masked().String()
}

// clientKey is limitKey of the request's client address.
func clientKey(r *http.Request) string {
	return limitKey(clientIP(r))
}

// maxUserAgentLen bounds the User-Agent we store in the audit log and carry into
// a break-glass notification, so an oversized header can't bloat either. The
// notification email is also protected from MIME injection by a random boundary
// (see email.buildMIME); this is defense-in-depth and storage hygiene.
const maxUserAgentLen = 512

func clampUserAgent(ua string) string {
	if len(ua) > maxUserAgentLen {
		return ua[:maxUserAgentLen]
	}
	return ua
}

func normalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func validEmail(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return false
	}
	// ParseAddress accepts display names; require the bare address to match.
	return strings.EqualFold(addr.Address, s) && strings.Contains(s, "@")
}
