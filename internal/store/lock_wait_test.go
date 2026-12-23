package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenWaitsForAWriter: a command that opens the database while the
// gateway is writing waits for it, as each of its changes does.
func TestOpenWaitsForAWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "auth.db")
	gateway, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	tx, err := gateway.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO totp_secrets (email, secret) VALUES ('a@example.com', 's')`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		command, err := OpenSQLite(path)
		if err == nil {
			err = command.DeleteTOTPSecret(ctx, "a@example.com")
			command.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the command did not wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := gateway.GetTOTPSecret(ctx, "a@example.com"); ok {
		t.Error("the secret is still there")
	}
}
