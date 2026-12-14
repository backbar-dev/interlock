package server

import "testing"

// The audit rows of team changes that earlier releases recorded are kept,
// and the audit page labels each as before.
func TestRemovedTeamAuditActionsAreLabelled(t *testing.T) {
	for action, label := range map[string]string{
		"team_create": "Team created", "workspace_create": "Team created", // retired-term-ok
		"team_member_add": "Team member added", "workspace_role_take": "Team role taken away", // retired-term-ok
	} {
		if got := adminActionLabel(action); got != label {
			t.Errorf("%s is labelled %q, want %q", action, got, label)
		}
	}
}
