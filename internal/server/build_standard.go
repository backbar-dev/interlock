//go:build !demo

package server

import (
	"context"
	"html/template"
	"net/http"

	"github.com/backbar-dev/interlock/internal/session"
)

// adminPages is true in the standard build: the admin pages and the admin
// door (/admin/, /totp) are served. A demonstration build has no gateway
// administrators and serves neither (build_demo.go).
const adminPages = true

// A recent personal sign-in can end sessions on other devices.
const allowSignOutEverywhere = true

// demoField is empty in the standard build, which has no demonstration
// sign-in.
type demoField = struct{}

// demoSignInAllowed allows every sign-in in the standard build, which has
// no demonstration accounts.
func (s *Server) demoSignInAllowed(context.Context, string) error {
	_ = s.demo
	return nil
}

// The standard build's side of the demonstration sign-in's hooks: each does
// nothing, and the standard build's routes, headers and pages are as they
// were.

func (s *Server) demoRoutes(*http.ServeMux)                 {}
func (s *Server) demoFilter(next http.Handler) http.Handler { return next }
func (s *Server) demoPage(page string, _ *pageData) string  { return page }
func (s *Server) demoScripts(pageData) []string             { return nil }
func loadDemoTemplates(pages, *template.Template) error     { return nil }

// demoAccountFor leaves the address a code was sent to as the address the
// session carries, in the standard build.
func (s *Server) demoAccountFor(http.ResponseWriter, *http.Request, *session.State) bool { return true }

// demoRedact leaves every value as it is in the standard build.
func demoRedact(v string) string { return v }
