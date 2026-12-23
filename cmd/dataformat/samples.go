package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/server"
	"github.com/backbar-dev/interlock/internal/store"
)

// at is the time every sample is written at, far from the real one, so that
// a time the store takes from its own clock can be told apart.
var at = time.Unix(4102444800, 0)

// Stand-ins for what differs from run to run.
const (
	aboutNow = "<now, in Unix seconds>"
	aLineage = "<lineage>"
)

// ledgerLines is the guard's ledger, in its volume.
const ledgerLines = "ledger/revocations.jsonl"

// samples writes a row to every table, then makes every kind of removal
// through the restore guard, and returns what is then in the database and in
// the guard's volume.
func samples(dir string, d Database, root string) (map[string]map[string]any, Guard, error) {
	none := func(err error) (map[string]map[string]any, Guard, error) { return nil, Guard{}, err }
	ctx := context.Background()
	path, vol := filepath.Join(dir, "samples.db"), filepath.Join(dir, "guard")
	st, g, err := sampleStore(ctx, path, vol)
	if err != nil {
		return none(err)
	}
	defer st.Close()
	row, _, err := st.RestoreGuard(ctx)
	if err != nil {
		return none(err)
	}
	rows, err := lastRows(path, d, row.Lineage)
	if err != nil {
		return none(err)
	}
	guard, err := guardFiles(ctx, st, g, path, vol, root, row.Lineage)
	return rows, guard, err
}

// sampleStore makes a database at path with a row in every table, written by
// the store and the server, and its restore guard at vol. The guard seals its
// ledger and names a secret as the server has it do.
func sampleStore(ctx context.Context, path, vol string) (*store.SQLite, *restoreguard.Guard, error) {
	keys, err := secretbox.NewKeyring(sampleKey, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Mkdir(vol, 0o700); err != nil {
		return nil, nil, err
	}
	st, err := store.OpenSQLite(path)
	if err != nil {
		return nil, nil, err
	}
	g := restoreguard.Open(vol, st, func() time.Time { return at })
	g.SetKeyring(keys.Seal, keys.Open)
	g.SetSecretID(restoreguard.SecretIDWith(keys.Open))
	_, _, err = g.Check(ctx)
	if err == nil {
		err = g.Settle(ctx, time.Time{})
	}
	if err == nil {
		err = write(ctx, st, keys)
	}
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	return st, g, nil
}

// write puts a row in every table. A new table needs a row here: lastRows
// refuses an empty one.
func write(ctx context.Context, st *store.SQLite, keys *secretbox.Keyring) error {
	var errs []error
	do := func(err error) { errs = append(errs, err) }
	id := func(n int64, err error) int64 { do(err); return n }
	flag := func(_ bool, err error) { do(err) }
	seal := func(plain string) string {
		v, err := keys.Seal(plain)
		do(err)
		return v
	}
	const ana, bo, day = "ana@example.com", "bo@example.com", "2100-01-01"
	later := at.Add(48 * time.Hour)

	do(server.WriteDataSamples(ctx, st, keys, at))
	_, _, err := st.ConsumeCode(ctx, ana, "192.0.2.1", "wrong", 5, 10, day, 20, 100, at)
	do(err)
	flag(st.MarkNewBrowserNotice(ctx, ana, day))

	do(st.SetTOTPSecret(ctx, store.StaffTOTPKey(ana), seal("staff secret")))
	secret := seal("ana's authenticator secret")
	do(st.SetTOTPSecret(ctx, ana, secret))
	_, _, err = st.UseTOTPStep(ctx, ana, secret, at.Unix()/30, at.Unix())
	do(err)
	_, err = st.ReserveTOTPAttempt(ctx, ana, time.Hour, at)
	do(err)
	do(st.SaveTOTPSetupCode(ctx, store.TOTPSetupCode{Email: ana, CodeHash: "setup-hash", CreatedBy: bo, CreatedAt: at, ExpiresAt: later}))

	do(st.CreateGroupOfKind(ctx, "inner", "Inner", store.GroupKindList))
	do(st.CreateGroupOfKind(ctx, "ward", "Ward", store.GroupKindList))
	_, err = st.AddGroupMembers(ctx, "ward", []string{ana, bo})
	do(err)
	do(st.AddGroupInclude(ctx, "ward", "inner"))
	do(st.CreateGroupOfKind(ctx, "clinic", "Clinic", store.GroupKindDomain))
	flag(st.SetGroupOrg(ctx, "clinic", "Example Health"))
	flag(st.SetGroupAddressForm(ctx, "clinic", "first.last"))
	do(st.AddGroupDomain(ctx, "clinic", "example.org"))
	do(st.SetGroupSyncState(ctx, store.GroupSyncState{Group: "ward", LastAttempt: at, LastSuccess: at, Status: store.GroupSyncHeld, Detail: "detail",
		PendingHash: "hash", PendingAddList: []string{ana, bo}, PendingRemoveList: []string{"cy@example.com", "di@example.com"},
		AcceptedList: []string{ana, bo}, HeldSince: at, KeptHash: "kept", AddedFrom: map[string]string{ana: "ana2@example.com", bo: "bo2@example.com"}}))

	role := func(ref string) store.RoleAssignment {
		return store.RoleAssignment{App: "rota", Role: "user", Kind: store.AssignPerson, Ref: ref, Until: later, How: store.AssignedByAdmin, CreatedBy: bo, CreatedAt: at}
	}
	do(st.ApplyRoleChanges(ctx, []store.RoleAssignment{role("cy@example.com"), role(ana)}, nil, nil))
	flag(st.MarkReminderSent(ctx, "rota", "user", ana, later, at))
	do(st.RecordRoleUse(ctx, ana, "rota", at))
	flag(st.MarkUnusedNotice(ctx, store.UnusedNotice{App: "rota", Role: "user", Ref: ana, Basis: at, SentAt: at}))
	flag(st.MarkAccessSummary(ctx, "2100-W01", at))
	_, err = st.CreateInvitations(ctx, []store.Invitation{{Email: ana, App: "rota", Role: "user", Until: later, Message: "message", TokenHash: "invite-hash", CreatedBy: bo, CreatedAt: at, SentAt: at, ExpiresAt: later}}, nil)
	do(err)

	design := id(st.CreateCardDesign(ctx, store.CardDesign{Name: "Design", Header: "#112233", Accent: "#445566", Stripe: true, Bar1: "#111111", Bar2: "#222222", Bar3: "#333333",
		LogoSource: store.DesignLogoOwn, LogoMode: store.DesignLogoPanel, Logo: []byte("logo"), LogoType: "image/png", Title: "Title", Steps: "One\nTwo", Size: "A5"}))
	card := func(label string) int64 {
		return id(st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: label, Note: "note", App: "rota", Role: store.RoleUser, TokenEnc: seal("token of " + label), TokenHash: "hash of " + label, Redirect: "/page", Status: store.BreakGlassActive, CreatedAt: at, UpdatedAt: at, DesignID: design}))
	}
	desk, door := card("desk"), card("door")
	do(st.RemintBreakGlassCode(ctx, desk, seal("the new desk"), "hash of the new desk"))
	do(st.MarkCardPDF(ctx, door, at))
	do(st.MarkCardTested(ctx, door, at))
	do(st.RecordBreakGlassEvent(ctx, store.BreakGlassEvent{CodeID: door, Label: "door", ClientIP: "192.0.2.1", UserAgent: "agent", Outcome: store.OutcomeGranted, CreatedAt: at}))
	do(st.PutScanLogo(ctx, "logo-key", []byte("png")))
	do(st.SetBrandingImage(ctx, store.BrandingLogo, []byte("logo"), "image/png"))
	do(st.SaveAppSettings(ctx, 3600, "ana@example.com,bo@example.com", "https://hook.example.org"))

	do(st.SavePasskeySetupCode(ctx, store.PasskeySetupCode{Email: ana, CodeHash: "setup-hash", CreatedBy: bo, CreatedAt: at, ExpiresAt: later}))
	pass := store.Passkey{Email: ana, CredentialID: []byte("credential"), Alg: -7, PublicKey: []byte("key"), UserHandle: []byte("handle"), SignCount: 3, Label: "label",
		AdminGrade: true, Device: store.DeviceComputer, Attachment: "platform", Transports: "internal,hybrid", CreatedAt: at}
	passkey := id(st.CreateVerifiedPasskey(ctx, pass, "setup-hash", at))
	do(st.TouchPasskey(ctx, passkey, 4, at))
	do(st.SavePasskeySetupCode(ctx, store.PasskeySetupCode{Email: ana, CodeHash: "setup-hash", CreatedBy: bo, CreatedAt: at, ExpiresAt: later}))

	signIn := func(hash string) int64 {
		return id(st.CreateSession(ctx, store.Session{Hash: []byte(hash), Email: ana, Kind: "member", Groups: "ward,inner", TOTP: true, Step: at.Unix(), StaffStep: at.Unix(),
			Passkey: passkey, Card: door, PasskeyVerified: true, SignedIn: at, Renewed: at, TTL: 12 * time.Hour, Expires: later, LastSeen: at, Device: "Safari on iPhone"}))
	}
	gone, here := signIn("ended"), signIn("session")
	do(st.DeleteSessions(ctx, []int64{gone}, store.EndedSession{Hash: []byte("ended"), At: at, Until: later}))
	do(st.CreateSessionAddress(ctx, store.SessionAddress{Hash: []byte("address"), SessionID: here, Host: "rota.example.org", Created: at}, nil))
	do(st.EndSessionsBefore(ctx, bo, at))
	do(st.SaveTOTPPending(ctx, store.TOTPPending{SessionID: here, Email: ana, Secret: seal("pending secret"), Source: store.TOTPSourceCode, CodeHash: "pending-hash", ExpiresAt: later}, at))
	do(st.SpendTOTPSetupCode(ctx, "spent-hash", ana, at))

	do(st.RecordAuthEvent(ctx, store.AuthEvent{Email: ana, EventType: store.AuthEventLogin, Outcome: store.AuthOutcomeOK, ClientIP: "192.0.2.1", UserAgent: "agent", CreatedAt: at}))
	do(st.RecordAppAccess(ctx, store.AppAccess{Email: ana, Host: "rota.example.org", Kind: "member", Bucket: at.Unix() / 3600, CreatedAt: at}))
	do(st.RecordAdminEvent(ctx, store.AdminEvent{Actor: bo, Action: store.AdminActionAccessRestore, Target: ana, Detail: "detail", ClientIP: "192.0.2.1", UserAgent: "agent", CreatedAt: at}))
	do(st.RecordMemberRead(ctx, "rota", "ward", "192.0.2.2", at))
	flag(st.ApproveMemberReader(ctx, "rota", "ward", bo, at))
	do(st.SuspendAccess(ctx, bo, ana, at))
	_, err = st.ReplaceDeclaredApps(ctx, []string{"rota"})
	do(err)
	_, err = st.FirstRun(ctx, "release", at)
	do(err)
	do(st.SetOwedRemovals(ctx, []string{restoreguard.OwedLine(restoreguard.Entry{Lineage: aLineage, Seq: 1, Gen: 2, At: at.Unix(), Kind: restoreguard.KindMember, Args: []string{"ward", bo}})}))
	do(st.AcceptGaps(ctx, []string{"lines:" + aLineage + ":1-1"}, at))
	do(st.QueueRestoreNotices(ctx, []store.RestoreNotice{{Address: ana, Subject: "subject", Text: "text", HTML: "html"}}, at))
	return errors.Join(errs...)
}

// damageLine is a line of the ledger that no release can read.
const damageLine = "not a line of the ledger\n"

// spoil makes every kind of gap in the ledger in vol that a file can have:
// its first line is lost, and a line at its end cannot be read.
func spoil(vol string) error {
	if err := loseFirstLine(vol); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(vol, filepath.FromSlash(ledgerLines)), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(damageLine)
	return errors.Join(err, f.Close())
}

// loseFirstLine drops the first line of the ledger in vol.
func loseFirstLine(vol string) error {
	path := filepath.Join(vol, filepath.FromSlash(ledgerLines))
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, rest, _ := bytes.Cut(b, []byte("\n"))
	return os.WriteFile(path, rest, 0o600)
}

// startKeepsRows writes a row to every table, closes the database, opens it
// again with open, and refuses a row that has changed. A step of the start
// that alters rows is a change that an earlier release may misread, and
// nothing else in the file shows it: put what the step makes of the old rows
// in the samples, or add to Meanings.
func startKeepsRows(dir string, open func(path string) (*store.SQLite, error)) error {
	path := filepath.Join(dir, "reopened.db")
	st, _, err := sampleStore(context.Background(), path, filepath.Join(dir, "reopened-guard"))
	if err != nil {
		return err
	}
	if err := st.Close(); err != nil {
		return err
	}
	before, err := everyRow(path)
	if err != nil {
		return err
	}
	if st, err = open(path); err != nil {
		return err
	}
	if err := st.Close(); err != nil {
		return err
	}
	after, err := everyRow(path)
	if err != nil {
		return err
	}
	for _, table := range slices.Sorted(maps.Keys(before)) {
		if !slices.Equal(before[table], after[table]) {
			return fmt.Errorf("a start changed the rows of %s, which the file does not show: put what it makes of the old rows in cmd/dataformat/samples.go, or add to Meanings", table)
		}
	}
	return nil
}

// everyRow is each table's rows, and refuses a table without any.
func everyRow(path string) (map[string][]string, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	d, err := describe(db)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for object := range d.Objects {
		table, ok := strings.CutPrefix(object, "table ")
		if !ok {
			continue
		}
		if out[table], err = tableRows(db, table); err != nil {
			return nil, err
		}
		if len(out[table]) == 0 {
			return nil, fmt.Errorf("%s holds no row", table)
		}
	}
	return out, nil
}

func tableRows(db *sql.DB, table string) ([]string, error) {
	rows, err := db.Query(`SELECT * FROM "` + table + `" ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		cells, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range cells {
			ptrs[i] = &cells[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%#v", cells))
	}
	return out, rows.Err()
}

// lastRows is the newest row of each table, by column.
func lastRows(path string, d Database, lineage string) (map[string]map[string]any, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	out := map[string]map[string]any{}
	for object := range d.Objects {
		table, ok := strings.CutPrefix(object, "table ")
		if !ok {
			continue
		}
		row, err := lastRow(db, table, lineage)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("no sample row in %s: write one in cmd/dataformat/samples.go", table)
		}
		if err != nil {
			return nil, err
		}
		out[table] = row
	}
	return out, nil
}

func lastRow(db *sql.DB, table, lineage string) (map[string]any, error) {
	rows, err := db.Query(`SELECT * FROM "` + table + `" ORDER BY rowid DESC LIMIT 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	if !rows.Next() {
		return nil, errors.Join(rows.Err(), sql.ErrNoRows)
	}
	cells, ptrs := make([]any, len(cols)), make([]any, len(cols))
	for i := range cells {
		ptrs[i] = &cells[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for i, c := range cols {
		out[c] = cell(cells[i])
		if v, ok := out[c].(string); ok {
			if out[c], err = opened(strings.ReplaceAll(v, lineage, aLineage)); err != nil {
				return nil, fmt.Errorf("%s.%s: %w", table, c, err)
			}
		}
	}
	return out, nil
}

// cell is a stored value, or a statement's argument, as the file shows it.
func cell(v any) any {
	switch v := v.(type) {
	case []byte:
		if v == nil {
			return nil
		}
		return "bytes " + hex.EncodeToString(v)
	case int64:
		if n := time.Now().Unix(); v > n-600 && v < n+600 {
			return aboutNow
		}
	}
	return v
}

// guardFiles makes every kind of removal and reads the volume back.
func guardFiles(ctx context.Context, st *store.SQLite, g *restoreguard.Guard, path, vol, root, lineage string) (Guard, error) {
	none := func(err error) (Guard, error) { return Guard{}, err }
	const ana, bo, cy = "ana@example.com", "bo@example.com", "cy@example.com"
	var errs []error
	do := func(err error) { errs = append(errs, err) }
	flag := func(_ bool, err error) { do(err) }
	w := g.Wrap(st)

	passkeys, err := st.ListPasskeys(ctx, ana)
	if err != nil || len(passkeys) == 0 {
		return none(fmt.Errorf("the sample passkey: %v", err))
	}
	flag(w.DeletePasskey(ctx, ana, passkeys[0].ID))
	cards, err := st.ListBreakGlassCodes(ctx)
	if err != nil || len(cards) == 0 {
		return none(fmt.Errorf("the sample cards: %v", err))
	}
	do(w.RemintBreakGlassCode(ctx, cards[0].ID, "", "hash of the newest"))
	do(w.RevokeBreakGlassCode(ctx, cards[0].ID))
	do(w.DeleteTOTPSecret(ctx, ana))
	do(w.RemoveGroupMember(ctx, "ward", bo))
	do(w.ApplyGroupSync(ctx, "ward", nil, []string{ana, bo}, nil))
	do(w.RemoveGroupInclude(ctx, "ward", "inner"))
	do(w.RemoveGroupDomain(ctx, "clinic", "example.org"))
	flag(w.WithdrawMemberReader(ctx, "rota", "ward"))
	_, err = st.AddGroupMembers(ctx, "ward", []string{cy})
	do(err)
	_, err = w.DeleteGuestAccount(ctx, cy, nil)
	do(err)
	do(w.DeleteGroup(ctx, "inner"))
	do(w.SuspendAccess(ctx, cy, ana, at))
	role := store.RoleAssignment{App: "rota", Role: "user", Kind: store.AssignPerson, Ref: ana, Until: at.Add(48 * time.Hour), How: store.AssignedByAdmin, CreatedAt: at}
	sooner := role
	sooner.Until = at.Add(time.Hour)
	do(w.ApplyRoleChanges(ctx, []store.RoleAssignment{sooner}, []store.RoleAssignment{role}, nil))
	do(w.ApplyRoleChanges(ctx, nil, []store.RoleAssignment{sooner}, nil))
	// A grant that is not there is not removed, so its line is voided.
	_, err = w.RemoveUnusedGrants(ctx, []store.RoleAssignment{role}, []store.AdminEvent{{CreatedAt: at}})
	do(err)
	if err := errors.Join(errs...); err != nil {
		return none(err)
	}

	out := Guard{Files: map[string][]string{}, Removals: map[string]string{}}
	read := func(name string) ([]string, error) {
		b, err := os.ReadFile(filepath.Join(vol, name))
		if err != nil {
			return nil, err
		}
		text, err := opened(string(b))
		return strings.Split(strings.TrimSuffix(strings.ReplaceAll(text, lineage, aLineage), "\n"), "\n"), err
	}
	if out.Files, err = volumeFiles(vol); err != nil {
		return none(err)
	}
	generation, err := read("generation")
	if err != nil {
		return none(err)
	}
	lines, err := read(ledgerLines)
	if err != nil {
		return none(err)
	}
	out.Files[ledgerLines] = lines[:1]
	// What each line is, as this release reads it back.
	box, err := secretbox.New(sampleKey)
	if err != nil {
		return none(err)
	}
	entries, bad, err := restoreguard.ReadLedger(vol, box.Open)
	if err != nil || bad != 0 || len(entries) != len(lines) {
		return none(fmt.Errorf("the sample ledger: %d lines, %d entries and %d bad lines: %v", len(lines), len(entries), bad, err))
	}
	for i, e := range entries {
		if _, seen := out.Removals[e.Kind]; !seen {
			out.Removals[e.Kind] = lines[i]
		}
	}
	// A removal that the ledger cannot record marks the generation file.
	ledger, kept := filepath.Join(vol, "ledger"), filepath.Join(filepath.Dir(vol), "ledger")
	if err := errors.Join(os.Rename(ledger, kept), os.WriteFile(ledger, nil, 0o600)); err != nil {
		return none(err)
	}
	if err := w.SuspendAccess(ctx, ana, bo, at); err != nil {
		return none(err)
	}
	incomplete, err := read("generation")
	if err != nil {
		return none(err)
	}
	if err := errors.Join(os.Remove(ledger), os.Rename(kept, ledger)); err != nil {
		return none(err)
	}
	// The ledger then has a gap of every kind to accept, and the mark is
	// written to it first.
	if err := spoil(vol); err != nil {
		return none(err)
	}
	if r, err := g.AcceptGap(ctx, path); err != nil || len(r.Gaps) != 0 {
		return none(fmt.Errorf("the sample gap was not accepted: %q, %v", r.Gaps, err))
	}
	if lines, err = read(ledgerLines); err != nil {
		return none(err)
	}
	mark, accepted := lines[len(lines)-2], lines[len(lines)-1]
	out.Removals[restoreguard.KindUnrecorded] = markCount.ReplaceAllString(mark, "${1}<generation>")
	out.Removals[restoreguard.KindAccepted] = unrecordedCount.ReplaceAllString(accepted, "${1}<generation>")
	kinds, err := constants(root, "internal/restoreguard")
	if err != nil {
		return none(err)
	}
	if err := everyKind(kinds, out.Removals); err != nil {
		return none(err)
	}

	// The generation counts the removals made above, which says nothing of
	// the format.
	for _, l := range slices.Concat(generation, incomplete) {
		if l != "" {
			out.Files["generation"] = append(out.Files["generation"], generationCount.ReplaceAllString(l, "${1}<generation>"))
		}
	}
	return out, nil
}

var (
	generationCount = regexp.MustCompile(`(^\S+ \S+ |incomplete \d+ )\d+`)
	markCount       = regexp.MustCompile(`("k":"unrecorded","a":\["\d+",")\d+`)
	unrecordedCount = regexp.MustCompile(`(unrecorded:\d+:)\d+`)
)

// everyKind refuses a kind of ledger entry without a sample.
func everyKind(constants, samples map[string]string) error {
	for name, kind := range constants {
		if _, ok := samples[kind]; strings.HasPrefix(name, "restoreguard.Kind") && !ok {
			return fmt.Errorf("no sample of the ledger kind %s: make one in cmd/dataformat/samples.go", kind)
		}
	}
	return nil
}

// volumeFiles lists the files in the guard's volume, and refuses one that
// this command does not sample.
func volumeFiles(vol string) (map[string][]string, error) {
	out := map[string][]string{}
	err := filepath.WalkDir(vol, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		name, err := filepath.Rel(vol, path)
		if err != nil {
			return err
		}
		switch name = filepath.ToSlash(name); name {
		case "generation", ledgerLines, "ledger/.lock":
			out[name] = []string{}
			return nil
		}
		return fmt.Errorf("the restore guard's volume holds %s, which cmd/dataformat/samples.go does not know: sample it there", name)
	})
	return out, err
}
