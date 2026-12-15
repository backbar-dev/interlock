//go:build demo

// The demonstration build's end-user strings, kept here and nowhere else.
// The strings marked "approved 8 December 2026" were approved by the owner
// as written (relayed by the Interlock owner session). Every other string
// was approved by the owner, 15 December 2026, as written; all of them are
// listed with the old strings in the handover's
// evidence/2026-12-15-demo-signin/STRINGS.md.

package server

const (
	// The sign-in page (/login), where the visitor chooses an account.
	msgDemoLoginTitle  = "Sign in to the demonstration"
	msgDemoLoginBody   = "We will email a sign-in code to the account you choose."
	msgDemoLoginChoose = "Choose an account:"
	msgDemoLoginAdmin  = "Administrator"
	msgDemoLoginMember = "Member"
	msgDemoLoginField  = "Email address"
	msgDemoStartButton = "Send the code" // approved 8 December 2026
	msgDemoLoginShared = "Every visitor to the demonstration shares these two accounts."
	msgDemoLoginError  = "Please choose the administrator or the member account."

	// The code page, in the demonstration build, and its inbox panel.
	msgDemoCodeLate    = "If the code has not arrived within a minute, you can send a new code." // approved 8 December 2026
	msgDemoCodeOther   = "Choose a different account"
	msgDemoInboxLabel  = "We sent this email to %s:" // the account's address
	msgDemoInboxEmpty  = "No email has arrived yet."
	msgDemoInboxHint   = "Select the code to enter it and sign in."
	msgDemoInboxButton = "Sign in with the code %s" // the code, for screen readers

	// The switch confirmation (GET /demo/switch, or a choice of the other
	// account while signed in).
	msgDemoSwitchTitle = "Switch to the %s account"                                                                       // the account's name
	msgDemoSwitchBody  = "You are signed in as %s. If you continue, we will sign you out and email a sign-in code to %s." // current, new
	msgDemoSwitchGo    = "Sign in as %s"                                                                                  // approved 8 December 2026; the new address
	msgDemoSwitchStay  = "Stay signed in as %s"                                                                           // approved 8 December 2026; the current address

	// The refusals, their titles and their link.
	msgDemoSignInGoneTitle = "This sign-in can no longer be used"
	msgDemoSignInGone      = "This sign-in has expired or has already been used. If you choose an account again, we will send a new code."
	msgDemoChooseAgain     = "Choose an account"
	msgDemoFullTitle       = "The demonstration is busy"
	msgDemoFull            = "The demonstration has as many sign-ins under way as it can hold. Please wait a few minutes and try again."

	// The sign-out page, which signs out this browser only: visitors share
	// the accounts, so the demonstration has no "Sign out on every device".
	msgDemoSignOutTitle = "Sign out"
	msgDemoSignOutBody  = "You are signed in as %s in this browser." // the account's address
)
