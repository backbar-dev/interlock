package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/store"
)

// at is the time every sample is written at, far from the real one, so that
// a time the store takes from its own clock can be told apart.
var at = time.Unix(4102444800, 0)

// Stand-ins for what differs from run to run.
const (
	aboutNow  = "<now, in Unix seconds>"
	aLineage  = "<lineage>"
	guardLine = "ledger/revocations.jsonl"
)

// samples writes a row to every table through the store's own methods, then
// makes every kind of removal through the restore guard, and returns what
// is then in the database and in the guard's volume.
func samples(dir string, d Database, root string) (map[string]map[string]any, Guard, error) {
	none := func(err error) (map[string]map[string]any, Guard, error) { return nil, Guard{}, err }
	ctx := context.Background()
	path, vol := filepath.Join(dir, "samples.db"), filepath.Join(dir, "guard")
	if err := os.Mkdir(vol, 0o700); err != nil {
		return none(err)
	}
	st, err := store.OpenSQLite(path)
	if err != nil {
		return none(err)
	}
	defer st.Close()
	g := restoreguard.Open(vol, st, func() time.Time { return at })
	// The seal is in Encodings, so the ledger's sample shows what is sealed.
	g.SetKeyring(
		func(plain string) (string, error) { return "sealed:" + plain, nil },
		func(s string) (string, error) { return strings.TrimPrefix(s, "sealed:"), nil })
	g.SetSecretID(func(string) string { return "<the secret's name>" })
	if _, _, err := g.Check(ctx); err != nil {
		return none(err)
	}
	if err := g.Settle(ctx, time.Time{}); err != nil {
		return none(err)
	}
	if err := write(ctx, st); err != nil {
		return none(err)
	}
	row, _, err := st.RestoreGuard(ctx)
	if err != nil {
		return none(err)
	}
	rows, err := lastRows(path, d, row.Lineage)
	if err != nil {
		return none(err)
	}
	guard, err := guardFiles(ctx, st, g, vol, root, row.Lineage)
	return rows, guard, err
}

// write puts a row in every table. A new table needs a row here: lastRows
// refuses an empty one.
func write(ctx context.Context, st *store.SQLite) error {
	var errs []error
	do := func(err error) { errs = append(errs, err) }
	id := func(n int64, err error) int64 { do(err); return n }
	flag := func(_ bool, err error) { do(err) }
	const ana, bo, day = "ana@example.com", "bo@example.com", "2100-01-01"
	soon, later := at.Add(time.Hour), at.Add(48*time.Hour)

	do(st.SaveCode(ctx, ana, "code-hash", soon))
	_, _, err := st.ConsumeCode(ctx, ana, "192.0.2.1", "wrong", 5, 10, day, 20, 100, at)
	do(err)
	flag(st.MarkNewBrowserNotice(ctx, ana, day))

	do(st.SetTOTPSecret(ctx, store.StaffTOTPKey(ana), "sealed"))
	do(st.SetTOTPSecret(ctx, ana, "sealed"))
	_, _, err = st.UseTOTPStep(ctx, ana, "sealed", at.Unix()/30, at.Unix())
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
		return id(st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: label, Note: "note", App: "rota", Role: store.RoleUser, TokenEnc: "sealed", TokenHash: "hash of " + label, Redirect: "/page", Status: store.BreakGlassActive, CreatedAt: at, UpdatedAt: at, DesignID: design}))
	}
	desk, door := card("desk"), card("door")
	do(st.RemintBreakGlassCode(ctx, desk, "sealed", "hash of the new desk"))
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
	flag(st.UseChallenge(ctx, []byte("challenge"), soon, at))

	signIn := func(hash string) int64 {
		return id(st.CreateSession(ctx, store.Session{Hash: []byte(hash), Email: ana, Kind: "member", Groups: "ward,inner", TOTP: true, Step: at.Unix(), StaffStep: at.Unix(),
			Passkey: passkey, Card: door, PasskeyVerified: true, SignedIn: at, Renewed: at, TTL: 12 * time.Hour, Expires: later, LastSeen: at, Device: "Safari on iPhone"}))
	}
	gone, here := signIn("ended"), signIn("session")
	do(st.DeleteSessions(ctx, []int64{gone}, store.EndedSession{Hash: []byte("ended"), At: at, Until: later}))
	do(st.CreateSessionAddress(ctx, store.SessionAddress{Hash: []byte("address"), SessionID: here, Host: "rota.example.org", Created: at}, nil))
	do(st.EndSessionsBefore(ctx, bo, at))
	do(st.SaveTOTPPending(ctx, store.TOTPPending{SessionID: here, Email: ana, Secret: "sealed", Source: store.TOTPSourceCode, CodeHash: "pending-hash", ExpiresAt: later}, at))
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
	_, err = st.ResealSecrets(ctx, at, func(_, v string) (string, bool, error) { return v, false, nil })
	do(err)
	do(st.RotateSealed(ctx, at, "sealed", nil))
	owed, err := json.Marshal(restoreguard.Entry{Lineage: aLineage, Seq: 1, Gen: 2, At: at.Unix(), Kind: restoreguard.KindMember, Args: []string{"ward", bo}})
	do(err)
	do(st.SetOwedRemovals(ctx, []string{string(owed)}))
	do(st.QueueRestoreNotices(ctx, []store.RestoreNotice{{Address: ana, Subject: "subject", Text: "text", HTML: "html"}}, at))
	return errors.Join(errs...)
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
		switch v := cells[i].(type) {
		case []byte:
			out[c] = "bytes " + hex.EncodeToString(v)
		case string:
			out[c] = strings.ReplaceAll(v, lineage, aLineage)
		case int64:
			out[c] = v
			if n := time.Now().Unix(); v > n-600 && v < n+600 {
				out[c] = aboutNow
			}
		default:
			out[c] = v
		}
	}
	return out, nil
}

// guardFiles makes every kind of removal and reads the volume back.
func guardFiles(ctx context.Context, st *store.SQLite, g *restoreguard.Guard, vol, root, lineage string) (Guard, error) {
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
	do(w.RemintBreakGlassCode(ctx, cards[0].ID, "sealed", "hash of the newest"))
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

	out := Guard{Files: map[string][]string{}, Removals: map[string][]string{}}
	read := func(name string) ([]string, error) {
		b, err := os.ReadFile(filepath.Join(vol, name))
		return strings.SplitAfter(strings.ReplaceAll(string(b), lineage, aLineage), "\n"), err
	}
	lines, err := read(guardLine)
	if err != nil {
		return none(err)
	}
	out.Files[guardLine] = lines[:1]
	generation, err := read("generation")
	if err != nil {
		return none(err)
	}
	entries, bad, err := restoreguard.ReadLedger(vol, func(s string) (string, error) { return strings.TrimPrefix(s, "sealed:"), nil })
	if err != nil || bad != 0 {
		return none(fmt.Errorf("the sample ledger: %d bad lines: %v", bad, err))
	}
	for _, e := range entries {
		if _, seen := out.Removals[e.Kind]; !seen {
			out.Removals[e.Kind] = append([]string{}, e.Args...)
		}
	}
	kinds, err := constants(root, "internal/restoreguard")
	if err != nil {
		return none(err)
	}
	for name, kind := range kinds {
		if _, ok := out.Removals[kind]; strings.HasPrefix(name, "restoreguard.Kind") && !ok {
			return none(fmt.Errorf("no sample of the ledger kind %s: make one in cmd/dataformat/samples.go", kind))
		}
	}

	// A removal that the ledger cannot record marks the generation file.
	if err := errors.Join(os.RemoveAll(filepath.Join(vol, "ledger")), os.WriteFile(filepath.Join(vol, "ledger"), nil, 0o600)); err != nil {
		return none(err)
	}
	if err := w.SuspendAccess(ctx, ana, bo, at); err != nil {
		return none(err)
	}
	incomplete, err := read("generation")
	if err != nil {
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

var generationCount = regexp.MustCompile(`(^\S+ \S+ |incomplete \d+ )\d+`)
