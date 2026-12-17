//go:build demo

package main

import (
	"context"
	"database/sql"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/demo"
	"github.com/backbar-dev/interlock/internal/restoreguard"
	"github.com/backbar-dev/interlock/internal/server"
	"github.com/backbar-dev/interlock/internal/store"
)

// -check-config makes the demonstration build's refusals: a production
// setting, and a database the demonstration did not make.
func TestCheckConfigRefusesProductionInTheDemoBuild(t *testing.T) {
	dir := checkEnv(t) // a standard environment: ADMIN_EMAILS, SMTP and so on
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "ADMIN_EMAILS") || !strings.Contains(out, "SMTP_HOST") {
		t.Errorf("a standard environment: code %d, %q", code, out)
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "ADMIN_EMAILS", "EMAIL_FROM", "COOKIE_INSECURE", "NETWORK_RANGES", "MEMBER_READERS_FILE", "GROUP_FEEDS",
			"TOTP_SETUP_CODE", "TOTP_ISSUER", "ALLOW_ADMIN_WITHOUT_TOTP", "SEED_ALLOW", "EMAIL_PREVIEW_DIR":
			os.Unsetenv(k)
		}
		for _, p := range []string{"SMTP_", "RESEND_", "MEMBER_READER_TOKEN_", "GROUP_FEED_", "BREAKGLASS_", "TOTP_"} {
			if strings.HasPrefix(k, p) {
				os.Unsetenv(k)
			}
		}
	}
	t.Setenv("DEMO_MODE", "on")
	t.Setenv("DEMO_DOMAIN", "demo.test")
	t.Setenv("AUTH_PUBLIC_URL", "https://auth.demo.test")
	t.Setenv("DOMAIN", "demo.test")
	t.Setenv("EMAIL_BACKEND", "capture")
	t.Setenv("DEMO_PERSONA_ROLES_FILE", "/etc/vps-auth/persona-roles.tsv")
	// An unmarked database (a standard gateway's) is refused.
	path := filepath.Join(dir, "auth.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE something (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "not made by a demonstration gateway") {
		t.Errorf("an unmarked database: code %d, %q", code, out)
	}
}

// The extended workflow must run the demonstration's end-to-end check
// unconditionally and cannot publish. The ordinary publisher may only ship
// the standard binary, and the demonstration publisher requires its own
// end to end job.
func TestCIRunsTheDemonstrationEndToEnd(t *testing.T) {
	src, err := os.ReadFile("e2e/demo/demo_test.go")
	if err != nil || !strings.Contains(string(src), "func TestVisitorSignsInAsEachAccount(") {
		t.Fatal("e2e/demo has no TestVisitorSignsInAsEachAccount")
	}
	raw, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	jobs := parseJobs(t, string(raw))
	e2e, ok := jobs["e2e"]
	if !ok {
		t.Fatal("CI has no e2e job")
	}
	if e2e.cond != "" || e2e.continueOnError {
		t.Errorf("the e2e job is conditional or may fail (if: %q)", e2e.cond)
	}
	for k, v := range e2e.env {
		if k == "GOFLAGS" || strings.Contains(v, "-run") {
			t.Errorf("the e2e job's env %s=%q can change which tests run", k, v)
		}
	}
	found := false
	for _, st := range e2e.steps {
		if found {
			continue
		}
		if strings.TrimSpace(st.run) == "scripts/e2e-demo.sh" {
			if st.cond != "" || st.continueOnError || st.shell != "" {
				t.Error("the step running scripts/e2e-demo.sh is conditional, may fail, or names its own shell")
			}
			for k, v := range st.env {
				if k == "GOFLAGS" || strings.Contains(v, "-run") {
					t.Errorf("the demonstration step's env %s=%q can change which tests run", k, v)
				}
			}
			found = true
			continue
		}
		if strings.Contains(st.run, "scripts/") && writesScripts(st.run) {
			t.Errorf("a step before the demonstration step writes to scripts/: %q", st.run)
		}
	}
	if !found {
		t.Error("the e2e job does not run scripts/e2e-demo.sh")
	}
	if _, ok := jobs["e2e-demo"]; ok {
		t.Error("a separate e2e-demo job is back: a skipped job counts as passing, so the check must be a step of e2e")
	}
	if _, exists := jobs["publish"]; exists || strings.Contains(string(raw), "packages: write") {
		t.Fatal("the optional demonstration checks must not publish")
	}
	ordinary, err := os.ReadFile(".github/workflows/ordinary.yml")
	if err != nil {
		t.Fatal(err)
	}
	checkStandardPublisher(t, string(ordinary))
	checkDemoPublisher(t, string(ordinary))
}

// The demonstration publisher runs only after the demonstration's end to end
// job and the standard publisher, from a protected main push, and promotes
// only demonstration tags. It is the last job in the file.
func checkDemoPublisher(t *testing.T, src string) {
	t.Helper()
	jobs := parseJobs(t, src)
	pub, e2e := jobs["publish-demo"], jobs["demo-e2e"]
	if pub == nil || e2e == nil || !slices.Contains(pub.needs, "build") ||
		!slices.Contains(pub.needs, "publish") || !slices.Contains(pub.needs, "demo-e2e") ||
		pub.continueOnError || e2e.cond != "" || e2e.continueOnError {
		t.Fatal("demonstration publication requires the standard publisher and the demonstration end to end job")
	}
	found := false
	for _, st := range e2e.steps {
		if strings.TrimSpace(st.run) == "scripts/e2e-demo.sh" && st.cond == "" && !st.continueOnError && st.shell == "" {
			found = true
		}
	}
	if !found {
		t.Fatal("the demo-e2e job does not run scripts/e2e-demo.sh unconditionally")
	}
	if pub.cond != "github.event_name == 'push' && github.repository == 'backbar-dev/interlock' && github.ref == 'refs/heads/main' && github.ref_protected" {
		t.Fatal("demonstration publication must only run on a successful protected main push")
	}
	for _, step := range pub.steps {
		if step.continueOnError || step.cond != "" {
			t.Fatal("a demonstration publisher step can be skipped or allowed to fail")
		}
	}
	_, publisher, ok := strings.Cut(src, "\n  publish-demo:\n")
	if !ok || strings.Count(publisher, "packages: write") != 1 {
		t.Fatal("the demonstration publisher must be the last job")
	}
	if strings.Count(publisher, "docker/build-push-action@") != 2 ||
		strings.Count(publisher, "build-args:") != 2 ||
		strings.Count(publisher, "build-args: GATEWAY_BUILD=demo\n") != 2 ||
		strings.Contains(publisher, "GATEWAY_BUILD=standard") {
		t.Fatal("both smoke and release builds must explicitly select demo")
	}
	if strings.Contains(publisher, `-t "$image:latest"`) || strings.Contains(publisher, `-t "$image:sha-`) {
		t.Fatal("the demonstration publisher must not write a standard tag")
	}
	for _, required := range []string{
		"for arch in amd64 arm64; do",
		`test "$(docker inspect -f '{{index .Config.Labels "org.backbar.gateway.build"}}' "$image")" = demo`,
		`test "$(sha256sum "$RUNNER_TEMP/$arch" | cut -d' ' -f1)" = "$expected"`,
		"actions/attest-build-provenance@",
		"gh attestation verify",
		`docker buildx imagetools create -t "$image:demo-sha-$GITHUB_SHA" -t "$image:demo" "$image@$DIGEST"`,
	} {
		_, rest, ok := strings.Cut(publisher, required)
		if !ok {
			t.Fatalf("missing or misplaced demonstration publisher check %q", required)
		}
		publisher = rest
	}
}

// This checks the repository's workflow conventions, just like parseJobs.
// Require both the independent build check and verification of the actual
// executable from each standard child before the index can be promoted.
func checkStandardPublisher(t *testing.T, src string) {
	t.Helper()
	jobs := parseJobs(t, src)
	pub, build := jobs["publish"], jobs["build"]
	if pub == nil || build == nil || !slices.Contains(pub.needs, "build") ||
		!slices.Contains(pub.needs, "containers") || !slices.Contains(pub.needs, "estate-terms") ||
		!slices.Contains(pub.needs, "retired-terms") || build.cond != "" ||
		build.continueOnError || pub.continueOnError {
		t.Fatal("standard publication requires successful builds and container checks")
	}
	if pub.cond != "github.event_name == 'push' && github.repository == 'backbar-dev/interlock' && github.ref == 'refs/heads/main' && github.ref_protected" {
		t.Fatal("standard publication must only run on a successful protected main push")
	}
	before, publisher, ok := strings.Cut(src, "\n  publish:\n")
	// The standard publisher ends where the demonstration publisher begins.
	publisher, _, _ = strings.Cut(publisher, "\n  publish-demo:\n")
	if !ok || strings.Contains(before, "packages: write") || strings.Count(publisher, "packages: write") != 1 {
		t.Fatal("only the standard publisher may write packages")
	}
	if !strings.Contains(before, "\n          scripts/check-no-demo.sh\n") {
		t.Fatal("missing standard binary boundary check")
	}
	for _, step := range pub.steps {
		if step.continueOnError || step.cond != "" {
			t.Fatal("a publisher step can be skipped or allowed to fail")
		}
	}
	if strings.Count(publisher, "docker/build-push-action@") != 2 ||
		strings.Count(publisher, "build-args:") != 2 ||
		strings.Count(publisher, "build-args: GATEWAY_BUILD=standard\n") != 2 {
		t.Fatal("both smoke and release builds must explicitly select standard")
	}
	for _, required := range []string{
		"for arch in amd64 arm64; do",
		`test "$(docker inspect -f '{{index .Config.Labels "org.backbar.gateway.build"}}' "$image")" = standard`,
		`test "$(sha256sum "$RUNNER_TEMP/$arch" | cut -d' ' -f1)" = "$expected"`,
		"actions/attest-build-provenance@",
		"gh attestation verify",
		"docker buildx imagetools create",
	} {
		_, rest, ok := strings.Cut(publisher, required)
		if !ok {
			t.Fatalf("missing or misplaced publisher check %q", required)
		}
		publisher = rest
	}
}

// writesScripts reports whether a step's command looks as if it writes a
// file under scripts/.
func writesScripts(run string) bool {
	for _, w := range []string{"> scripts/", ">scripts/", ">> scripts/", "tee scripts/", "cp ", "mv ", "sed -i", "chmod", "rm ", "ln "} {
		if strings.Contains(run, w) && strings.Contains(run, "scripts/") {
			return true
		}
	}
	return false
}

// ciJob is what TestCIRunsTheDemonstrationEndToEnd reads of a CI job.
type ciJob struct {
	cond            string
	continueOnError bool
	needs           []string
	env             map[string]string
	steps           []ciStep
}

type ciStep struct {
	run             string
	cond            string
	shell           string
	continueOnError bool
	env             map[string]string
}

// parseJobs reads the jobs of a GitHub Actions workflow in the shape this
// repository writes it: two-space indentation, each job at two spaces, its
// keys at four, its env entries at six, its steps as "- " items at six with
// their keys at eight and their env entries at ten. It reads only what the
// test needs.
func parseJobs(t *testing.T, src string) map[string]*ciJob {
	t.Helper()
	jobs := map[string]*ciJob{}
	var cur *ciJob
	var step *ciStep
	inJobs, inSteps, inJobEnv, inStepEnv := false, false, false, false
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, val, _ := strings.Cut(trim, ":")
		val = strings.TrimSpace(val)
		switch {
		case indent == 0:
			inJobs = trim == "jobs:"
			cur, step, inSteps = nil, nil, false
		case !inJobs:
		case indent == 2:
			if val != "" {
				t.Fatalf("ci.yml: unexpected line in jobs: %q", line)
			}
			cur = &ciJob{env: map[string]string{}}
			jobs[key] = cur
			step, inSteps, inJobEnv = nil, false, false
		case indent == 4 && cur != nil:
			inSteps, inJobEnv = key == "steps", key == "env"
			switch key {
			case "if":
				cur.cond = val
			case "continue-on-error":
				cur.continueOnError = val != "false"
			case "needs":
				for _, n := range strings.Split(strings.Trim(val, "[]"), ",") {
					if n = strings.TrimSpace(n); n != "" {
						cur.needs = append(cur.needs, n)
					}
				}
			}
		case inJobEnv && indent == 6:
			cur.env[key] = val
		case inSteps && indent == 6 && strings.HasPrefix(trim, "- "):
			cur.steps = append(cur.steps, ciStep{env: map[string]string{}})
			step = &cur.steps[len(cur.steps)-1]
			inStepEnv = false
			k, v, _ := strings.Cut(strings.TrimPrefix(trim, "- "), ":")
			stepKey(step, k, strings.TrimSpace(v))
		case inSteps && indent == 8 && step != nil:
			inStepEnv = key == "env"
			stepKey(step, key, val)
		case inStepEnv && indent == 10 && step != nil:
			step.env[key] = val
		}
	}
	return jobs
}

func stepKey(st *ciStep, key, val string) {
	switch key {
	case "run":
		st.run = val
	case "if":
		st.cond = val
	case "shell":
		st.shell = val
	case "continue-on-error":
		st.continueOnError = val != "false"
	}
}

// startDemo gives the two shared accounts exactly the roles of the role
// map, joins the mailbox to the server, and leaves the public listener as it
// is: nothing else listens.
func TestStartDemoGivesTheAccountsTheirRoles(t *testing.T) {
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
		SessionRememberTTL: time.Hour, SessionMaxAge: time.Hour, EmailBackend: "capture",
		DataEncryptionKey:    make([]byte, 32),
		AppRolesFile:         write("app-roles.tsv", "club\tuser\tUser\tclub.{$DOMAIN}\nclub\tadmin\tAdministrator\tclub.{$DOMAIN}\n"),
		DemoPersonaRolesFile: write("persona-roles.tsv", "admin\tclub\tadmin\nadmin\tclub\tuser\nmember\tclub\tuser\n"),
		OTPLength:            6, OTPTTL: 10 * time.Minute, OTPMaxAttempts: 5,
	}
	config.FillRateLimits(cfg)
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := newSender(&config.Config{EmailBackend: "log"}, st); err == nil {
		t.Error("a transport other than capture was accepted")
	}
	sender, err := newSender(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sender.(*demo.Mailbox); !ok {
		t.Fatalf("the demonstration's sender is %T", sender)
	}
	srv, err := server.New(cfg, st, sender)
	if err != nil {
		t.Fatal(err)
	}
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	ln, stop, err := startDemo(context.Background(), cfg, srv, st, restoreguard.Open("", st, time.Now), public, make(chan error, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer stop(context.Background())
	if ln != public {
		t.Error("startDemo changed the public listener")
	}
	as, err := st.ListRoleAssignments(context.Background(), "club")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, a := range as {
		got[a.Ref+" "+a.Role] = true
	}
	if len(got) != 3 || !got["admin@example.com admin"] || !got["admin@example.com user"] || !got["member@example.com user"] {
		t.Errorf("the accounts' roles: %v", got)
	}
	// A role the manifest does not declare stops the start.
	cfg.DemoPersonaRolesFile = write("bad-roles.tsv", "admin\tclub\towner\nmember\tclub\tuser\n")
	if _, _, err := startDemo(context.Background(), cfg, srv, st, nil, public, nil); err == nil || !strings.Contains(err.Error(), "does not declare") {
		t.Errorf("an undeclared role: %v", err)
	}
}
