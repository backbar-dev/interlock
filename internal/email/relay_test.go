package email

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// relay takes one connection over STARTTLS and gives end the connection once
// the whole message has arrived. It returns a sender that trusts it.
func relay(t *testing.T, end func(c net.Conn, r *bufio.Reader)) *SMTPSender {
	t.Helper()
	signer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(signer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(signer.Certificate())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, "220 relay\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				fmt.Fprint(c, "250-relay\r\n250 STARTTLS\r\n")
			case cmd == "STARTTLS":
				fmt.Fprint(c, "220 go\r\n")
				c = tls.Server(c, &tls.Config{Certificates: signer.TLS.Certificates})
				r = bufio.NewReader(c)
			case cmd == "DATA":
				fmt.Fprint(c, "354 go\r\n")
				for line != ".\r\n" {
					if line, err = r.ReadString('\n'); err != nil {
						return
					}
				}
				end(c, r)
				return
			default:
				fmt.Fprint(c, "250 ok\r\n")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	return &SMTPSender{Host: host, Port: n, From: "gate@example.com", roots: roots}
}

// TestSendEndsWhenTheRelayHasTheMessage: what a relay does with QUIT is no
// part of the send, a refusal of the message is a failure, and silence after
// the whole message is told apart from both.
func TestSendEndsWhenTheRelayHasTheMessage(t *testing.T) {
	accept := func(c net.Conn, r *bufio.Reader) {
		fmt.Fprint(c, "250 queued\r\n")
		r.ReadString('\n') // QUIT
	}
	stall := func(c net.Conn, r *bufio.Reader) { r.ReadString(0) }
	for _, c := range []struct {
		name                string
		end                 func(net.Conn, *bufio.Reader)
		failed, unconfirmed bool
	}{
		{"accepts, and closes at QUIT", accept, false, false},
		{"accepts, and closes at once", func(c net.Conn, _ *bufio.Reader) { fmt.Fprint(c, "250 queued\r\n") }, false, false},
		{"accepts, and never answers QUIT", func(c net.Conn, r *bufio.Reader) { accept(c, r); stall(c, r) }, false, false},
		{"refuses QUIT", func(c net.Conn, r *bufio.Reader) { accept(c, r); fmt.Fprint(c, "500 no\r\n") }, false, false},
		{"refuses the message", func(c net.Conn, _ *bufio.Reader) { fmt.Fprint(c, "554 no\r\n") }, true, false},
		{"closes without an answer", func(net.Conn, *bufio.Reader) {}, true, true},
		{"never answers", stall, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := relay(t, c.end)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			err := s.Send(ctx, Message{To: "a@example.com", Subject: "s", Text: "t"})
			if (err != nil) != c.failed || errors.Is(err, ErrUnconfirmed) != c.unconfirmed {
				t.Errorf("Send = %v, want failed %v, unconfirmed %v", err, c.failed, c.unconfirmed)
			}
		})
	}
}

// TestResendUnconfirmed: only a request that was sent and had no answer may
// have been accepted.
func TestResendUnconfirmed(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer silent.Close()
	for _, c := range []struct {
		name string
		dial string
		want bool
	}{{"no answer", silent.Listener.Addr().String(), true}, {"no connection", "127.0.0.1:1", false}} {
		client := &http.Client{Transport: &http.Transport{DialTLSContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, c.dial)
		}}}
		err := (&ResendSender{APIKey: "k", From: "gate@example.com", Client: client}).Send(context.Background(), Message{To: "a@example.com", Subject: "s", Text: "t"})
		if err == nil || errors.Is(err, ErrUnconfirmed) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
