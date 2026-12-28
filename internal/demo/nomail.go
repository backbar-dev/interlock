//go:build demo

package demo

import (
	"context"

	"github.com/backbar-dev/interlock/internal/email"
)

// NoMail is the demonstration's mail transport. It drops every message, so
// no mail leaves the gateway whatever asks for it.
type NoMail struct{}

// Send drops the message.
func (NoMail) Send(context.Context, email.Message) error { return nil }
