package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/store"
)

// PreflightManifest reads the app roles manifest before the store is
// opened, so that a manifest refused for a @team or @tenant line stops the // retired-term-ok
// gateway before the store's migration drops any team data (G94). Its
// refusal names, for each such app, what takes effect once the line is
// deleted, read from the database without changing it. Any other problem
// is left to New, which reads the manifest again.
func PreflightManifest(cfg *config.Config) error {
	m, err := loadAppRoles(cfg.AppRolesFile, cfg.Domain, nil)
	if err == nil || len(m.RemovedTeamApps) == 0 {
		return nil
	}
	return fmt.Errorf("server: %w. %s", err, teamAppRefusal(m, cfg.SQLitePath, time.Now()))
}

// teamAppRefusal says, for each app the manifest was refused for a team
// line, what an earlier release kept from taking effect in it and gives
// once the line is deleted: the roles given across the whole app, its open
// invitations, the groups whose members it may read, and its card lines.
func teamAppRefusal(m roles.Manifest, dbPath string, now time.Time) string {
	held, err := store.ReadDormantGrants(dbPath, m.RemovedTeamApps, now)
	var out []string
	for _, app := range m.RemovedTeamApps {
		if err != nil {
			out = append(out, fmt.Sprintf("The gateway could not read the database to list what %s holds across the whole app (%v). Before deleting its line, review the roles, open invitations, group reads and card lines on /admin/apps/%s, since an earlier release kept them from taking effect and they take effect once the line is deleted.", app, err, app))
			continue
		}
		d := held[app]
		var parts []string
		add := func(items []string, one, many string) {
			if len(items) == 0 {
				return
			}
			noun := one
			if len(items) > 1 {
				noun = many
			}
			parts = append(parts, fmt.Sprintf("%d %s (%s)", len(items), noun, strings.Join(items, "; ")))
		}
		add(d.Roles, "role given across the app", "roles given across the app")
		add(d.Invitations, "open invitation", "open invitations")
		add(d.MemberReads, "group whose members the app may read", "groups whose members the app may read")
		if a := m.Apps[app]; a != nil {
			var cardRoles, cardPages []string
			for r := range a.CardRoles {
				cardRoles = append(cardRoles, r)
			}
			slices.Sort(cardRoles)
			for _, c := range a.CardPages {
				cardPages = append(cardPages, c.Path)
			}
			add(cardRoles, "@card-role line", "@card-role lines")
			add(cardPages, "@card-page line", "@card-page lines")
		}
		if len(parts) == 0 {
			out = append(out, fmt.Sprintf("Nothing is held across the whole of %s, so deleting its line gives no one access.", app))
			continue
		}
		out = append(out, fmt.Sprintf("An earlier release kept these from taking effect in %s, and they take effect once its line is deleted: %s. Review them on /admin/apps/%s before deleting the line.", app, joinAnd(parts), app))
	}
	return strings.Join(out, " ")
}
