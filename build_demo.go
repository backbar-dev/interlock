//go:build demo

package main

import (
	"context"
	"errors"
	"net"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/email"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/server"
	"github.com/backbar-dev/interlock/internal/store"
)

// buildIncomplete is nil: the demonstration gateway serves.
func buildIncomplete() error { return nil }

// newSender keeps every message in the gateway: the demonstration emails
// nobody.
func newSender(cfg *config.Config, _ *store.SQLite) (email.Sender, error) {
	if err := checkSender(cfg); err != nil {
		return nil, err
	}
	return demo.NewMailbox(), nil
}

// checkSender is -check-config's check of the mail transport.
func checkSender(cfg *config.Config) error {
	if cfg.EmailBackend != "capture" {
		return errors.New("EMAIL_BACKEND must be capture in the demonstration build")
	}
	return nil
}

// startDemo gives the two shared accounts their roles and starts the
// demonstration's limits. Nothing listens apart from the public listener,
// which is returned as it is.
func startDemo(_ context.Context, _ *config.Config, srv *server.Server, st *store.SQLite, _ *restoreguard.Guard, publicLn net.Listener, _ chan<- error) (net.Listener, func(context.Context), error) {
	if err := srv.StartDemo(st); err != nil {
		return nil, nil, err
	}
	return publicLn, func(context.Context) {}, nil
}
