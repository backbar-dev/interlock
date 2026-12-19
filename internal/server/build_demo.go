//go:build demo

package server

// adminPages is false in a demonstration build, which has no gateway
// administrators: /admin/, /admin and the admin door (/totp and its setup)
// are not routed, so they answer as an unknown path does, and no step of the
// admin second factor exists to be skipped.
const adminPages = false

// Visitors share accounts. No visitor can end another visitor’s session.
const allowSignOutEverywhere = false

// demoField is the demonstration sign-in, set by StartDemo (signin_demo.go).
type demoField = *demoSignIn
