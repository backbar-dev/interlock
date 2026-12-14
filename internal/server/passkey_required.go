// An app that admits only a sign-in made with a verified passkey (@require passkey
// in the app roles manifest), and the setup code that makes a passkey a
// verified one.
//
// The rule is off unless the manifest marks an app. While it is off, none of
// this file's pages or handlers answer, no passkey is stored as verified,
// and no page changes.
//
// A passkey is verified only when its owner adds it with a setup code that
// an administrator created for them and gave them outside the inbox. The
// grade is set when the passkey is stored and never afterwards. Without the
// code a passkey is only as strong as the mailbox that an emailed code
// reaches, which is the weakness the rule exists to close.

package server

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/backbar-dev/interlock/internal/otp"
	"github.com/backbar-dev/interlock/internal/store"
	"github.com/backbar-dev/interlock/internal/totp"
)

// passkeySetupCodeTTL is how long a passkey setup code lasts.
const passkeySetupCodeTTL = totpSetupCodeTTL

// The wording of the rule, which the owner approved on 14 December 2026. It
// is gathered here so that it can be read and changed in one place.
const (
	msgPkNeededLead = "This page can only be opened after you sign in with an approved passkey."
	msgPkNeededHow  = "If an administrator has given you a setup code, you can add an approved passkey on"
	msgPkNeededLink = "Your passkeys"

	msgPkSetupHas      = "You have an approved passkey."
	msgPkSetupLabel    = "If an administrator has given you a setup code, enter the setup code here before you add a passkey:"
	msgPkSetupButton   = "Use this setup code"
	msgPkSetupReady    = "Interlock has accepted the setup code. The next passkey you add on this device will be an approved passkey."
	msgPkSetupWrong    = "The setup code is not correct. Please check the setup code and enter it again."
	msgPkSetupTooMany  = "Too many setup codes have been entered. Please wait and try again."
	msgPkSetupUnavail  = "Interlock could not check the setup code just now. Please try again in a moment."
	msgPkSetupExpired  = "This page had expired. Please enter the setup code again."
	msgPkSetupGone     = "The setup code has expired or has already been used, so Interlock has not added your passkey. Please ask an administrator for a new setup code."
	tabPasskeyCodes    = "Passkey setup codes"
	msgPkCodesSub      = "A setup code lets one person add an approved passkey. Give the setup code to the person directly, not by email."
	msgPkCodesLabel    = "Email address of the person:"
	msgPkCodesButton   = "Create a setup code"
	msgPkCodesBadEmail = "Interlock has not created a setup code, because the email address is not valid."
	msgPkCodesHeading  = "Setup code for %s"
	msgPkCodesNote     = "%s can enter this setup code on Your passkeys until %s."
	msgPkCodesOnce     = "Interlock shows this setup code once."
	msgPkCodesSubject  = "A passkey setup code was created for %s"
	msgPkCodesLine     = "A setup code for an approved passkey was created for %s. The setup code can be used until %s."
	msgPkCodesAudit    = "expires %s"
)

// passkeyNeeded is the denial page's wording for a person refused by an app
// that needs a verified passkey.
type passkeyNeeded struct{ Lead, How, Link, URL string }

// passkeySetupView is the setup-code step on Your passkeys.
type passkeySetupView struct {
	Has    string // the person already has a verified passkey
	Ready  string // a code was accepted: the next passkey added is verified
	Form   bool
	Label  string
	Button string
	Error  string
}

// passkeyCodesView is the Passkey setup codes page.
type passkeyCodesView struct {
	Title, Sub, Label, Button string
	NewCode                   *totpNewCodeView
}

// verifiedPasskeysOn reports whether the rule is in use: passkeys are on and
// the manifest marks an app. An app marked while passkeys are off admits
// nobody, since no session can then have been started with a passkey.
func (s *Server) verifiedPasskeysOn() bool {
	return s.cfg.PasskeysEnabled && s.appRoles.AnyPasskey()
}

// passkeySetupAttemptKey keys the per-address count of passkey setup codes
// entered, apart from every other count in totp_failures.
func passkeySetupAttemptKey(email string) string { return "pksetup:" + email }

// passkeySetupView builds the setup-code step for the passkeys page, or nil
// while the rule is off.
func (s *Server) passkeySetupView(pp *passkeyPage, setup, setupErr string) *passkeySetupView {
	if !s.verifiedPasskeysOn() {
		return nil
	}
	v := &passkeySetupView{Label: msgPkSetupLabel, Button: msgPkSetupButton, Error: setupErr}
	for _, row := range pp.Rows {
		if row.Verified {
			v.Has = msgPkSetupHas
		}
	}
	switch {
	case setup != "" && pp.CanAdd:
		v.Ready = msgPkSetupReady
	case pp.OnNetwork == "":
		v.Form = true
	}
	return v
}

// handlePasskeySetupCode takes a setup code on Your passkeys. A right code
// is not spent here: the page it shows mints a challenge that carries the
// code's hash, and the code is spent when the passkey is stored
// (CreateVerifiedPasskey), so a person who loses the page can enter the
// code again within its day.
//
// The setup code stands in for the recent emailed code that an ordinary
// passkey needs (mayUseSetupCode), so a person who is already signed in
// does not sign in again to enter it. An administrator must still have
// passed the second factor. A wrong code is counted against the client's
// address and against the person, with the limits of the authenticator
// setup code.
func (s *Server) handlePasskeySetupCode(w http.ResponseWriter, r *http.Request) {
	// The origin is checked before anything else, as for every post, so
	// that another origin learns nothing about whether the rule is on.
	if s.passkeysOff(w, r) || !s.requireSameOrigin(w, r) {
		return
	}
	if !s.verifiedPasskeysOn() {
		http.NotFound(w, r)
		return
	}
	now := s.now()
	id, role, ok := s.passkeySession(r)
	if !ok {
		http.Redirect(w, r, s.loginURL(s.passkeysURL()), http.StatusFound)
		return
	}
	if !s.mayUseSetupCode(id, role) {
		// An administrator passes the second factor first, and is sent
		// to it, so that no sign-in by email is asked for in its place.
		http.Redirect(w, r, s.stepUpURL(s.passkeysURL()), http.StatusFound)
		return
	}
	if s.computerOnNetwork(r) {
		http.Redirect(w, r, s.passkeysURL(), http.StatusFound)
		return
	}
	fail := func(status int, msg string) { s.renderPasskeysSetup(w, r, id, role, false, "", status, msg) }
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		fail(http.StatusForbidden, msgPkSetupExpired)
		return
	}
	ctx, ip := r.Context(), clientIP(r)
	if !s.wrongCodes.Allow(limitKey(ip)) {
		fail(http.StatusTooManyRequests, msgPkSetupTooMany)
		return
	}
	n, err := s.store.ReserveTOTPAttempt(ctx, passkeySetupAttemptKey(id.Email), totpLockoutWindow, now)
	if err != nil {
		slog.Error("reserve passkey setup code attempt", "email", logValue(id.Email), "err", logErr(err))
		fail(http.StatusServiceUnavailable, msgPkSetupUnavail)
		return
	}
	if n > s.cfg.OTPMaxAttempts {
		s.recordAuth(r, id.Email, store.AuthEventPasskeySetup, store.AuthOutcomeLockedOut)
		fail(http.StatusTooManyRequests, msgPkSetupTooMany)
		return
	}
	c, found, err := s.store.GetPasskeySetupCode(ctx, id.Email)
	if err != nil {
		slog.Error("check passkey setup code", "email", logValue(id.Email), "err", logErr(err))
		fail(http.StatusServiceUnavailable, msgPkSetupUnavail)
		return
	}
	// The comparison is of hashes, in constant time, and is made whether or
	// not the person has a code.
	typed := otp.Hash(totp.NormalizeSetupCode(r.PostFormValue("code")))
	match := otp.Equal(c.CodeHash, typed)
	if !found || !now.Before(c.ExpiresAt) || !match {
		s.recordAuth(r, id.Email, store.AuthEventPasskeySetup, store.AuthOutcomeWrongCode)
		fail(http.StatusUnauthorized, msgPkSetupWrong)
		return
	}
	s.wrongCodes.Refund(limitKey(ip))
	if err := s.store.ClearTOTPFailures(ctx, passkeySetupAttemptKey(id.Email)); err != nil {
		slog.Error("clear passkey setup code attempts", "email", logValue(id.Email), "err", logErr(err))
	}
	s.recordAuth(r, id.Email, store.AuthEventPasskeySetup, store.AuthOutcomeOK)
	s.renderPasskeysSetup(w, r, id, role, false, c.CodeHash, http.StatusOK, "")
}

func (s *Server) renderPasskeyCodes(w http.ResponseWriter, r *http.Request, status int, warning string, code *totpNewCodeView) {
	s.renderAdmin(w, r, status, "admin_passkey_codes", adminData{
		Title: tabPasskeyCodes, Warning: warning,
		PasskeyCodes: &passkeyCodesView{Title: tabPasskeyCodes, Sub: msgPkCodesSub, Label: msgPkCodesLabel, Button: msgPkCodesButton, NewCode: code},
	})
}

// handleAdminPasskeyCodes shows the Passkey setup codes page.
func (s *Server) handleAdminPasskeyCodes(w http.ResponseWriter, r *http.Request) {
	if !s.verifiedPasskeysOn() {
		http.NotFound(w, r)
		return
	}
	s.renderPasskeyCodes(w, r, http.StatusOK, "", nil)
}

// handleAdminPasskeyCode creates a setup code for one person and shows it
// once. Only its hash is stored, and a new code replaces the last one for
// the same address. An administrator may create one for themselves: the
// admin pages already ask for the second step, and a server with one
// administrator could not otherwise use the rule. Every code is recorded in
// the admin audit and the other administrators are told.
func (s *Server) handleAdminPasskeyCode(w http.ResponseWriter, r *http.Request) {
	// The form token and the origin are checked first, as for every admin
	// post.
	if !s.checkCSRF(w, r) {
		return
	}
	if !s.verifiedPasskeysOn() {
		http.NotFound(w, r)
		return
	}
	ctx, now, actor := r.Context(), s.now(), s.adminActor(r)
	target := normalizeEmail(r.PostFormValue("email"))
	if !validEmail(target) {
		s.renderPasskeyCodes(w, r, http.StatusBadRequest, msgPkCodesBadEmail, nil)
		return
	}
	code, err := totp.NewSetupCode()
	if err != nil {
		s.adminError(w, r)
		return
	}
	until := now.Add(passkeySetupCodeTTL)
	if err := s.store.SavePasskeySetupCode(ctx, store.PasskeySetupCode{
		Email: target, CodeHash: otp.Hash(code), CreatedBy: actor, CreatedAt: now, ExpiresAt: until,
	}); err != nil {
		s.adminError(w, r)
		return
	}
	stamp := s.noticeStamp(until)
	s.auditAdmin(r, store.AdminActionPasskeySetupCode, target, fmt.Sprintf(msgPkCodesAudit, stamp))
	s.emailOtherAdmins(actor, fmt.Sprintf(msgPkCodesSubject, target), []string{fmt.Sprintf(msgPkCodesLine, target, stamp)})
	// Rendered, not redirected, so the code is shown once and is in no
	// address or history; reloading the page drops it.
	s.renderPasskeyCodes(w, r, http.StatusOK, "", &totpNewCodeView{
		Heading: fmt.Sprintf(msgPkCodesHeading, target),
		Code:    totp.FormatSetupCode(code),
		Note:    fmt.Sprintf(msgPkCodesNote, target, stamp),
		Once:    msgPkCodesOnce,
	})
}
