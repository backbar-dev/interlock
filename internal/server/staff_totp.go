package server

import (
	"context"
	"net/http"
	"time"

	"github.com/backbar-dev/interlock/internal/authz"
	"github.com/backbar-dev/interlock/internal/config"
	"github.com/backbar-dev/interlock/internal/session"
	"github.com/backbar-dev/interlock/internal/store"
)

// The staff domain list is the authority for a staff address. A setup
// code neither creates an account nor gives it any app role.
func (s *Server) staffAuthenticator(ctx context.Context, email string) bool {
	if !adminPages || !s.cfg.TOTPEnabled || s.cfg.DataClass != config.DataClassHealth ||
		!validEmail(email) || s.isSysadminAddress(email) || s.rolesUnavailable(ctx) ||
		s.knownRole(ctx, email) != authz.RoleUser {
		return false
	}
	return !s.suspendedInRoleData(s.roleData(ctx), email)
}

// Only a person's email sign-in can take this path. A card, guest,
// admin, passkey or machine session cannot become a staff step.
func (s *Server) staffAtDoor(ctx context.Context, id *session.Identity) bool {
	return id != nil && id.Kind == "" && id.PK == 0 && !id.TOTP && !isAdminSession(id) &&
		id.Auth > 1 && id.SID != 0 && s.staffAuthenticator(ctx, id.Email)
}

// A staff credential and an administrator credential stay distinct
// across promotion, demotion, restart and rollback.
func (s *Server) stepAccount(email string) string {
	if s.policy.Role(email) == authz.RoleAdmin {
		return email
	}
	return store.StaffTOTPKey(email)
}

func (s *Server) staffStepFresh(ctx context.Context, id *session.Identity) bool {
	if id == nil || id.StaffStep < id.Auth || id.StaffStep <= 1 {
		return false
	}
	now := s.now().Unix()
	return id.StaffStep <= now && now-id.StaffStep < int64(adminStepMaxAge.Seconds()) &&
		s.staffAtDoor(ctx, id)
}

func (s *Server) stepHeld(ctx context.Context, id *session.Identity) bool {
	if s.policy.Role(id.Email) == authz.RoleAdmin {
		return s.adminTierHeld(id)
	}
	return s.staffStepFresh(ctx, id)
}

func (s *Server) stepDest(id *session.Identity, rd string) string {
	if s.policy.Role(id.Email) == authz.RoleAdmin {
		return s.adminDest(rd)
	}
	return s.loginRedirect(rd)
}

// Rotate the caller's token only. Preserve the original sign-in and
// its expiry. In particular, never mint an admin step from a staff key.
func (s *Server) grantStep(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time, staff bool) error {
	next := session.Identity{Email: id.Email, Auth: id.Auth, SID: id.SID}
	role := authz.RoleUser
	if staff {
		if !s.staffAtDoor(r.Context(), id) {
			return errGrantGone
		}
		next.StaffStep = now.Unix()
	} else {
		if id.Kind != "" || s.policy.Role(id.Email) != authz.RoleAdmin {
			return errGrantGone
		}
		role = authz.RoleAdmin
		next.TOTP, next.Step, next.PK, next.PKV = true, now.Unix(), id.PK, id.PKV
	}
	next.Groups = s.computeGroups(r.Context(), id.Email, role)
	return s.startSession(w, r, next, s.sessions.SessionTTL(id), now)
}
