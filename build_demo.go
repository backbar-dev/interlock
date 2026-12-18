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

// demoMaxSignIns is how many sign-ins may be under way at once, each with
// its own throwaway delivery, before the demonstration says it is busy. A
// delivery lasts as long as its code.
const demoMaxSignIns = 500

// demoSignInsPerClient is how many of those one visitor may hold, counted
// by an IPv4 address or an IPv6 /56 (demoCapKey); the oldest gives way to a
// new one. Ten lets a room of people behind one hospital address sign in
// together.
const demoSignInsPerClient = 10

// demoSignInsPerNetwork is how many one wider network may hold, counted by
// an IPv4 /24 or an IPv6 /48 (demoNetworkKey), since one party can hold a
// whole /48 for free; the oldest gives way to a new one. Fifty is a tenth of
// the 500, so filling them needs ten such networks, and when they are full
// the network that holds the most gives up a place to a newcomer from a
// network that holds fewer.
const demoSignInsPerNetwork = 50

// newSender is the demonstration's own mailbox: no mail leaves the
// gateway, and each sign-in's message is kept for its own code page.
func newSender(cfg *config.Config, _ *store.SQLite) (email.Sender, error) {
	if err := checkSender(cfg); err != nil {
		return nil, err
	}
	return demo.NewMailbox(demoMaxSignIns, demoSignInsPerClient, demoSignInsPerNetwork, cfg.OTPTTL), nil
}

// checkSender is -check-config's check of the mail transport.
func checkSender(cfg *config.Config) error {
	if cfg.EmailBackend != "capture" {
		return errors.New("EMAIL_BACKEND must be capture in the demonstration build")
	}
	return nil
}

// startDemo starts the demonstration sign-in: the two shared accounts are
// given their roles, and the mailbox is joined to the server. Nothing
// listens apart from the public listener, which is returned as it is.
func startDemo(_ context.Context, _ *config.Config, srv *server.Server, st *store.SQLite, _ *restoreguard.Guard, publicLn net.Listener, _ chan<- error) (net.Listener, func(context.Context), error) {
	if err := srv.StartDemo(st); err != nil {
		return nil, nil, err
	}
	return publicLn, func(context.Context) {}, nil
}
