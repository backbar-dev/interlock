package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/store"
)

// runAfterRestore is -after-restore: the platform's restore script runs it
// once the database is back, in the gateway's own container and environment:
//
//	docker compose run --rm --no-deps auth -after-restore
//
// It marks the database, so the next start, or a running gateway's next
// check, treats it as restored whatever the guard directory holds. It takes
// no lock, so it works with the gateway stopped or running.
func runAfterRestore(stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := st.MarkRestored(ctx); err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	fmt.Fprintf(stdout, restoreguard.MsgMarked+"\n", cfg.SQLitePath)
	return 0
}

// runCheckRevocations is -check-revocations, for a restore drill: it reads
// the guard directory and the database, never writing either, and prints
// counts and times only. It returns 1 when a restore is pending or a
// recorded removal does not hold, and exitRecordGap when only a gap in the
// record that nobody has accepted keeps it from passing.
func runCheckRevocations(stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	kr, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		fmt.Fprintln(stderr, "secrets:", err)
		return 1
	}
	r, err := restoreguard.Inspect(cfg.RestoreGuardDir, cfg.SQLitePath, kr.Open)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	return printReport(stdout, r)
}

// exitRecordGap is -check-revocations's exit code for a gap alone. The
// platform's restore reads it, to warn and carry on.
const exitRecordGap = 3

func printReport(stdout io.Writer, r restoreguard.Report) int {
	for _, l := range r.Lines {
		fmt.Fprintln(stdout, l)
	}
	switch {
	case r.Holds:
		return 0
	case r.GapOnly:
		return exitRecordGap
	}
	return 1
}

// runAcceptRecordGap is -accept-record-gap: it records, outside the backups,
// that an administrator accepts the gaps the check finds now, then prints the
// check's report and returns its code. A gap found later fails the check
// again.
func runAcceptRecordGap(stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	guard, err := cliGuard(ctx, cfg, st)
	if err != nil {
		fmt.Fprintln(stderr, "restore guard:", err)
		return 1
	}
	r, err := guard.AcceptGap(ctx, cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "restore guard:", err)
		return 1
	}
	return printReport(stdout, r)
}

// cliGuard opens the restore guard for a command that changes an
// authenticator beside a running gateway: it reads the database's guard so
// that the removal is recorded with the current generation, names secrets
// as the gateway does, and never prunes the ledger the gateway appends to.
func cliGuard(ctx context.Context, cfg *config.Config, st *store.SQLite) (*restoreguard.Guard, error) {
	kr, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return nil, err
	}
	g := restoreguard.Open(cfg.RestoreGuardDir, st, time.Now)
	if err := g.Problem(); err != nil && !*forceUnrecorded {
		return nil, fmt.Errorf("%w; the change was not made, since it could not be recorded outside the backups (-force-unrecorded makes it anyway)", err)
	}
	g.SetKeyring(kr.Seal, kr.Open)
	g.SetSecretID(restoreguard.SecretIDWith(kr.Open))
	return g, g.LoadRow(ctx)
}

// forceUnrecorded is -force-unrecorded.
var forceUnrecorded = new(bool)
