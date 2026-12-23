package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/breakglass"
	"github.com/backbar-dev/interlock/internal/otp"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/server"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// stored maps a column to the constants whose values it holds, as patterns
// of "package.Name". A new constant that a pattern matches is in the file
// with nothing else to do.
var stored = map[string][]string{
	"break_glass_codes.role":   {"store.RoleUser"},
	"break_glass_codes.status": {"store.BreakGlass(Active|Revoked)"},
	"card_designs.logo_mode":   {"store.DesignLogo(AsIs|White|Panel)"},
	"card_designs.logo_source": {"store.DesignLogo(Site|Own|None)"},
	"code_wrong_days.email":    {"store.SiteWrongCodes"},
	"group_sync_state.status":  {"store.GroupSync.*"},
	"groups.kind":              {"store.GroupKind.*"},
	"passkeys.alg":             {"passkey.Alg.*"},
	"passkeys.device":          {"store.Device.*"},
	"role_assignments.how":     {"store.AssignedBy.*"},
	"role_assignments.kind":    {"store.Assign(DomainGroup|List|Person|Network|Guests)"},
	"secret_reseals.name":      {"store.resealDerivedName"},
	"sessions.kind":            {"session.Kind.*"},
	"totp_pending.source":      {"store.TOTPSource.*"},
	"totp_secrets.email":       {"store.staffKeyPrefix"},
	// The log entries a query reads: whether someone has signed in before,
	// and whether a suspension was lifted.
	"auth_events.event_type": {"store.AuthEventLogin"},
	"auth_events.outcome":    {"store.AuthOutcomeOK"},
	"admin_events.action":    {"store.AdminActionAccessRestore"},
}

// notStored are the other constants of the three packages. The words of the
// logs are here, since a release shows a word it does not know as it is
// (TestUnknownLogWordsAreShown), and so are the wording and names that no
// later start reads back.
var notStored = []string{
	"store.AdminAction.*", "store.AuthEvent.*", "store.AuthOutcome.*", "store.Outcome.*",
	"store.Consume.*", "store.Removed.*", "store.demoBuild", "store.SchemaVersion", "store.staffDomainPattern",
	"store.DefaultDesign.*", "store.StandardDesignName", "store.BrandingLogo", "store.baselineRelease",
	"store..*(Schema|Cols|SQL|Select|Columns)",
	// The cookies, which the browser holds and not the server, and the
	// parts of a passkey as the browser sends it.
	"session..*Cookie", "session.typ.*", "session.legacyFlowNames",
	"session.(HandoffTTL|maxHandoffs|SignedOutTTL)",
	"passkey.(flag|cose).*", "passkey.maxCredentialID",
}

// madeUp stands for the value of a constant that is made from another, or
// by iota, which no column may hold.
const madeUp = "(made)"

// constants are the constants declared at the top level of a package, as
// "package.Name" to value.
func constants(root, dir string) (map[string]string, error) {
	out := map[string]string{}
	files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				v := s.(*ast.ValueSpec)
				for i, id := range v.Names {
					// With no value of its own, a constant repeats the
					// expression above it.
					value := madeUp
					if i < len(v.Values) {
						value = literal(v.Values[i])
					}
					out[f.Name.Name+"."+id.Name] = value
				}
			}
		}
	}
	return out, nil
}

// literal is the value of a string or integer constant, written plainly or
// as a conversion such as Kind("list"), and madeUp for any other.
func literal(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return x.Value
		}
		if s, err := strconv.Unquote(x.Value); err == nil {
			return s
		}
	case *ast.ParenExpr:
		return literal(x.X)
	case *ast.UnaryExpr:
		if s := literal(x.X); x.Op == token.SUB && s != madeUp {
			return "-" + s
		}
	case *ast.CallExpr:
		if len(x.Args) == 1 {
			return literal(x.Args[0])
		}
	}
	return madeUp
}

func values(root string) (map[string][]string, error) {
	all := map[string]string{}
	for _, dir := range []string{"internal/store", "internal/session", "internal/passkey"} {
		cs, err := constants(root, dir)
		if err != nil {
			return nil, err
		}
		for k, v := range cs {
			all[k] = v
		}
	}
	return columnValues(all)
}

// columnValues gives each column its values, and refuses a pattern that
// matches nothing and a constant that no pattern matches.
func columnValues(all map[string]string) (map[string][]string, error) {
	out := map[string][]string{"card_designs.size": slices.Clone(breakglass.SizeOrder)}
	claimed := map[string]bool{}
	match := func(pattern string) ([]string, error) {
		re, err := regexp.Compile("^" + strings.Replace(pattern, ".", `\.`, 1) + "$")
		if err != nil {
			return nil, err
		}
		var found []string
		for name := range all {
			if re.MatchString(name) {
				claimed[name] = true
				found = append(found, all[name])
			}
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("cmd/dataformat/values.go: no constant is named %s", pattern)
		}
		return found, nil
	}
	for column, patterns := range stored {
		for _, p := range patterns {
			found, err := match(p)
			if err != nil {
				return nil, err
			}
			if slices.Contains(found, madeUp) {
				return nil, fmt.Errorf("a constant for %s is made from another; write its value out", column)
			}
			out[column] = append(out[column], found...)
		}
		slices.Sort(out[column])
	}
	for _, p := range notStored {
		if _, err := match(p); err != nil {
			return nil, err
		}
	}
	var missed []string
	for name := range all {
		if !claimed[name] {
			missed = append(missed, name)
		}
	}
	if len(missed) > 0 {
		slices.Sort(missed)
		return nil, fmt.Errorf("say in cmd/dataformat/values.go which column holds %s, or that none does", strings.Join(missed, ", "))
	}
	return out, nil
}

// sealedSample is "sample" sealed under sampleKey. An earlier release's
// values must still open.
const sealedSample = "v1:Aj69aZ4FAs2ifVUUEeLpi_w8A-thad_q9OTTOKi7dqEQdw"

// sampleKey is the at-rest key that the samples are sealed with.
var sampleKey = make([]byte, 32)

var sealedValue = regexp.MustCompile(`v1:[A-Za-z0-9_-]{38,}`)

// opened puts what each sealed value in text holds in its place. It opens
// them with the standard library alone, as AES-256-GCM with a 12-byte nonce
// in front and no additional data, so a seal made in any other way is
// refused here even when this release's own secretbox opens it.
func opened(text string) (string, error) {
	block, err := aes.NewCipher(sampleKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	var bad error
	out := sealedValue.ReplaceAllStringFunc(text, func(v string) string {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(v, "v1:"))
		if err == nil {
			b, err = gcm.Open(nil, b[:12], b[12:], nil)
		}
		if err != nil {
			bad = fmt.Errorf("a sealed value is not plain AES-256-GCM, so an earlier release could not open it: %w", err)
		}
		return "sealed(" + string(b) + ")"
	})
	return out, bad
}

// encodings are what the server makes of a value before it is stored.
func encodings() (map[string]string, error) {
	box, err := secretbox.New(sampleKey)
	if err != nil {
		return nil, err
	}
	if plain, err := box.Open(sealedSample); err != nil || plain != "sample" {
		return nil, fmt.Errorf("secretbox no longer opens what it sealed: %v. Add to Meanings and seal a new sample", err)
	}
	sealed, err := box.Seal("sample")
	if err != nil {
		return nil, err
	}
	fresh, err := opened(sealed)
	if err != nil {
		return nil, err
	}
	if fresh != "sealed(sample)" {
		return nil, errors.New("secretbox seals in a form that opened does not know")
	}
	out := map[string]string{
		"card, invitation and setup code hash": otp.Hash("sample"),
		"session token hash":                   hex.EncodeToString(session.TokenHash("sample")),
		"sealed value":                         "v1: AES-256-GCM, a 12-byte nonce in front, no additional data, base64url without padding",
		"sealed value, opened by this release": sealedSample,
	}
	maps.Copy(out, server.DataForms(at))
	return out, nil
}

// answers asks the server's fixed questions of an empty database, and the
// restore guard's of a record of one removal.
func answers(dir string) (map[string]string, error) {
	st, err := store.OpenSQLite(filepath.Join(dir, "answers.db"))
	if err != nil {
		return nil, err
	}
	out, err := server.DataAnswers(context.Background(), st, at)
	if err := errors.Join(err, st.Close()); err != nil {
		return nil, err
	}
	soon, ago := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	first := func(vol, _ string, _ func() error) error { return loseFirstLine(vol) }
	for i, q := range []struct {
		question string
		removed  time.Time
		change   func(vol, path string, accept func() error) error
	}{
		{"the check after a restore passes with access given again after its removal", ago, nil},
		{"the check after a restore passes with access held from before its removal", soon, nil},
		{"the check after a restore passes with the first line of the record missing", ago, first},
		{"the check after a restore passes with the first line of the record missing and accepted", ago,
			func(vol, path string, accept func() error) error {
				return errors.Join(first(vol, path, accept), accept())
			}},
		{"the check after a restore passes with the first line of the record missing and accepted for another database", ago,
			func(vol, path string, accept func() error) error {
				return errors.Join(first(vol, path, accept), accept(), forgetAccepted(path))
			}},
	} {
		holds, err := checkHolds(dir, fmt.Sprint("answer", i), q.removed, q.change)
		if err != nil {
			return nil, err
		}
		out[q.question] = map[bool]string{true: "yes", false: "no"}[holds]
	}
	return out, nil
}

// forgetAccepted leaves the database at path as a backup from before the
// acceptance has it.
func forgetAccepted(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	_, err = db.Exec(`DELETE FROM restore_accepted`)
	return errors.Join(err, db.Close())
}

// checkHolds takes someone off a list at the time removed, puts them on it
// again now, makes change to the guard's volume, and reports whether
// -check-revocations then passes.
func checkHolds(dir, name string, removed time.Time, change func(vol, path string, accept func() error) error) (bool, error) {
	ctx := context.Background()
	path, vol := filepath.Join(dir, name+".db"), filepath.Join(dir, name)
	keys, err := secretbox.NewKeyring(sampleKey, nil)
	if err != nil {
		return false, err
	}
	if err := os.Mkdir(vol, 0o700); err != nil {
		return false, err
	}
	st, err := store.OpenSQLite(path)
	if err != nil {
		return false, err
	}
	defer st.Close()
	g := restoreguard.Open(vol, st, func() time.Time { return removed })
	g.SetKeyring(keys.Seal, keys.Open)
	add := func() error { _, err := st.AddGroupMembers(ctx, "ward", []string{"ana@example.com"}); return err }
	_, _, err = g.Check(ctx)
	for _, step := range []func() error{
		func() error { return g.Settle(ctx, time.Time{}) },
		func() error { return st.CreateGroupOfKind(ctx, "ward", "Ward", store.GroupKindList) },
		add,
		func() error { return g.Wrap(st).RemoveGroupMember(ctx, "ward", "ana@example.com") },
		add,
		func() error {
			if change == nil {
				return nil
			}
			return change(vol, path, func() error { _, err := g.AcceptGap(ctx, path); return err })
		},
	} {
		if err == nil {
			err = step()
		}
	}
	if err != nil {
		return false, err
	}
	r, err := restoreguard.Inspect(vol, path, keys.Open)
	return r.Holds, err
}
