// The audit's labels for the team changes that earlier releases recorded.
// Teams have been removed from Backbar, but their rows stay in the admin
// audit, so the audit page still labels each. The owner approved the labels
// on 8 December 2026.

package server

const (
	msgTeamAuditCreate = "Team created"
	msgTeamAuditRetire = "Team retired"
	msgTeamAuditAdd    = "Team member added"
	msgTeamAuditRemove = "Team member removed"
	msgTeamAuditGive   = "Team role given"
	msgTeamAuditTake   = "Team role taken away"
)

// removedTeamActions are the stored actions of those rows, under their
// names after and before the workspace was renamed the team. // retired-term-ok
var removedTeamActions = map[string]string{
	"team_create": msgTeamAuditCreate, "workspace_create": msgTeamAuditCreate, // retired-term-ok
	"team_retire": msgTeamAuditRetire, "workspace_retire": msgTeamAuditRetire, // retired-term-ok
	"team_member_add": msgTeamAuditAdd, "workspace_member_add": msgTeamAuditAdd, // retired-term-ok
	"team_member_remove": msgTeamAuditRemove, "workspace_member_remove": msgTeamAuditRemove, // retired-term-ok
	"team_role_give": msgTeamAuditGive, "workspace_role_give": msgTeamAuditGive, // retired-term-ok
	"team_role_take": msgTeamAuditTake, "workspace_role_take": msgTeamAuditTake, // retired-term-ok
}

func init() {
	for action, label := range removedTeamActions {
		adminActionLabels[action] = label
	}
}
