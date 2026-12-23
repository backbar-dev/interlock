package main

import (
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/backbar-dev/interlock/internal/breakglass"
	"github.com/backbar-dev/interlock/internal/otp"
	"github.com/backbar-dev/interlock/internal/secretbox"
	"github.com/backbar-dev/interlock/internal/session"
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

// notStored are the other string constants of the store. The words of the
// logs are here, since a release shows a word it does not know as it is
// (TestUnknownLogWordsAreShown), and so are the wording and names that no
// later start reads back.
var notStored = []string{
	"store.AdminAction.*", "store.AuthEvent.*", "store.AuthOutcome.*", "store.Outcome.*",
	"store.DefaultDesign.*", "store.StandardDesignName", "store.BrandingLogo", "store.baselineRelease",
	"store..*(Schema|Cols|SQL|Select|Columns)",
}

// constants are the string and integer constants declared at the top level of
// a package, as "package.Name" to value.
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
					if i >= len(v.Values) {
						continue
					}
					if text, ok := literal(v.Values[i]); ok {
						out[f.Name.Name+"."+id.Name] = text
					}
				}
			}
		}
	}
	return out, nil
}

// literal is the value of a string or integer constant. One made from
// another is "(made)", which no column may hold.
func literal(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		switch x.Kind {
		case token.STRING:
			s, err := strconv.Unquote(x.Value)
			return s, err == nil
		case token.INT:
			return x.Value, true
		}
	case *ast.UnaryExpr:
		if s, ok := literal(x.X); ok && x.Op == token.SUB {
			return "-" + s, true
		}
	case *ast.BinaryExpr:
		_, ok := literal(x.X)
		return "(made)", ok
	}
	return "", false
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
// matches nothing and a constant of the store that no pattern matches.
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
			if slices.Contains(found, "(made)") {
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
	for name, v := range all {
		if _, err := strconv.Atoi(v); err != nil && strings.HasPrefix(name, "store.") && !claimed[name] {
			missed = append(missed, name)
		}
	}
	if len(missed) > 0 {
		slices.Sort(missed)
		return nil, fmt.Errorf("say in cmd/dataformat/values.go which column holds %s, or that none does", strings.Join(missed, ", "))
	}
	return out, nil
}

// sealedSample is "sample" sealed under a key of 32 zero bytes. An earlier
// release's values must still open.
const sealedSample = "v1:Aj69aZ4FAs2ifVUUEeLpi_w8A-thad_q9OTTOKi7dqEQdw"

// encodings are what the layers above the store make of a secret before it
// is stored.
func encodings() (map[string]string, error) {
	box, err := secretbox.New(make([]byte, 32))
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
	prefix, body, _ := strings.Cut(sealed, ":")
	return map[string]string{
		"card, invitation and setup code hash":    otp.Hash("sample"),
		"emailed code hash, under a key of zeros": otp.HashKeyed("123456", make([]byte, 32)),
		"session token hash":                      hex.EncodeToString(session.TokenHash("sample")),
		"sealed value":                            fmt.Sprintf("%s: and %d characters for sample", prefix, len(body)),
		"sealed value, opened by this release":    sealedSample,
	}, nil
}
