package main

import (
	"context"
	"database/sql"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/server"
)

// deploy/data.json describes the database as opening it leaves it. This
// holds the rest of a start, in run's order, to changing no table, so that
// the file describes a running gateway's database too.
func TestAStartMakesTheWholeSchemaWhenItOpensTheDatabase(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := &config.Config{
		PublicURL: "https://auth.demo.test", Domain: "demo.test", CookieDomain: "demo.test",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"), SessionTTL: time.Hour, SessionRenew: time.Minute,
		SessionMaxAge: time.Hour, EmailBackend: "log",
		DataEncryptionKey: make([]byte, 32),
		SQLitePath:        filepath.Join(dir, "auth.db"),
		AppRolesFile:      write("app-roles.tsv", "club\tuser\tUser\tclub.{$DOMAIN}\n"),
		OTPLength:         6, OTPTTL: 10 * time.Minute, OTPMaxAttempts: 5,
	}
	if config.Build == "demo" {
		cfg.EmailBackend = "capture"
		cfg.DemoPersonaRolesFile = write("persona-roles.tsv", "admin\tclub\tuser\nmember\tclub\tuser\n")
	}
	config.FillRateLimits(cfg)
	st, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	opened := wholeSchema(t, cfg.SQLitePath)

	restoreguard.RequireMountPoint = false
	t.Cleanup(func() { restoreguard.RequireMountPoint = true })
	guard := restoreguard.Open(t.TempDir(), st, time.Now)
	sender, err := newSender(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(cfg, guard.Wrap(st), sender)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.GuardRestores(ctx, guard); err != nil {
		t.Fatal(err)
	}
	srv.StartFeeds(ctx)
	srv.StartReminders(ctx)
	srv.StartAccessReview(ctx)
	srv.StartRestoreWatch(ctx, guard, func() {})
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	_, stop, err := startDemo(ctx, cfg, srv, st, guard, public, make(chan error, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer stop(context.Background())
	srv.StartScanLogos(ctx)
	if _, err := st.ListGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if started := wholeSchema(t, cfg.SQLitePath); !slices.Equal(opened, started) {
		t.Errorf("a step after openStore changed the schema, so deploy/data.json does not describe it:\nopened  %q\nstarted %q", opened, started)
	}
}

func wholeSchema(t *testing.T, path string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT 'version ' || user_version FROM pragma_user_version UNION ALL SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if rows.Err() != nil || len(out) < 10 {
		t.Fatalf("%d objects, %v", len(out), rows.Err())
	}
	return out
}
