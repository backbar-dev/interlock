//go:build demo

// The demonstration build's end-user strings, kept here and nowhere else.

package server

const (
	// Shown on each of the demonstration's own pages.
	msgDemoShared = "This is a public demonstration. Every visitor shares the same two accounts and the same data."

	// The buttons that lead back into the demonstration.
	msgDemoTryAgain = "Try again"
	msgDemoGoBackIn = "Return to the demonstration"

	// The sign-in host opened by something that is not a current browser.
	msgDemoFrontTitle = "The demonstration"
	msgDemoFront      = "You can open the demonstration without an account of your own."
	msgDemoGoIn       = "Open the demonstration"

	// A browser that keeps no cookies.
	msgDemoCookiesTitle = "The demonstration needs cookies"
	msgDemoCookies      = "We have not received a cookie that the demonstration needs from your browser. If your browser blocks cookies, allow cookies for this site, then try again."

	// A browser that was sent back to us before its page could open, whether
	// the browser, the app or the gateway lost the session.
	msgDemoStoppedTitle = "We have not been able to open the demonstration"
	msgDemoStopped      = "Your browser was sent back to us before the page could open. Please try again. If you see this message again, your browser may be blocking cookies, or the page may have a fault."

	// Too many sessions started from one address.
	msgDemoBusyTitle = "The demonstration is busy"
	msgDemoBusy      = "We have received a large number of visits from your network. Please wait a few minutes, then try again."

	// The signed-out page.
	msgDemoSignedOutTitle = "You are signed out"
	msgDemoSignedOut      = "You are signed out of the demonstration in this browser."

	// The page whose button switches account.
	msgDemoSwitchTitle = "Switch to the %s account"                                 // the account's name
	msgDemoSwitchBody  = "If you continue, we will sign you in as %s."              // the new address
	msgDemoSwitchSend  = "If you continue, we will show you a sign-in code for %s." // the new address
	msgDemoSwitchGo    = "Sign in as %s"                                            // the new address
	msgDemoSwitchStay  = "Stay signed in as %s"                                     // the current address

	// The page that takes the administrator's code, and the email beside it.
	msgDemoCodeTitle = "Sign in as the administrator"
	msgDemoCodeBody  = "We have made a sign-in code for %s. The code is in Club mail on this page." // the administrator's address
	msgDemoCodeStay  = "Continue as %s"                                                             // the member's address
	msgDemoNewCode   = "Send a new code"

	// A code that can no longer be used.
	msgDemoGoneTitle = "This sign-in code can no longer be used"
	msgDemoGone      = "The code has expired or has already been used, or the demonstration has been reset since we made the code. If your browser blocks cookies, allow cookies for this site before you send a new code."

	// A page the member may not open.
	msgDemoDeniedTitle = "This page is for the administrator"
	msgDemoDenied      = "You are signed in as %s, and the member account is not allowed to open this page."
	msgDemoToAdmin     = "Switch to administrator"

	// A switch that names neither account.
	msgDemoChoiceTitle = "This link does not name an account"
	msgDemoChoice      = "The demonstration has an administrator account and a member account, and this link names neither."

	// The sign-out page, which signs out this browser only: visitors share
	// the accounts, so the demonstration has no "Sign out on every device".
	msgDemoSignOutTitle = "Sign out"
	msgDemoSignOutBody  = "You are signed in as %s in this browser." // the account's address
)
