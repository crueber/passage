package admin

import (
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/go-chi/chi/v5"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/web"
)

// invitationAccessURL is the canonical URL of an invitation's access page.
func invitationAccessURL(id string) string {
	return "/admin/users/invitations/" + id + "/access"
}

// invitationAppAccess is one app row on the invitation access page: the app,
// whether the invitation stages access to it, and the staged group and role
// checkboxes.
type invitationAppAccess struct {
	App       *app.App
	HasAccess bool
	Groups    []assignmentOption
	Roles     []assignmentOption
}

// invitationAccessData is the render data for the invitation access page.
type invitationAccessData struct {
	basePage
	Invitation *user.Invitation
	Apps       []invitationAppAccess
}

// GetInvitationAccess renders the page where an administrator stages what an
// invitation will grant when the recipient accepts. An invitation that is no
// longer pending has nothing left to grant, so it is not editable.
func (h *Handler) GetInvitationAccess(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()

	inv, err := h.userSvc.GetInvitationByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrInvitationNotFound) {
			http.Redirect(w, r, "/admin/users/invite?flash=invite-not-found", http.StatusFound)
			return
		}
		h.logger.Error("admin: get invitation for access page", "invitation_id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !inv.Pending() {
		http.Redirect(w, r, "/admin/users/invite?flash=invite-locked", http.StatusFound)
		return
	}

	allApps, err := h.apps.List(ctx)
	if err != nil {
		h.logger.Error("admin: list apps for invitation access page", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	staged, err := h.userSvc.GetInvitationAccess(ctx, id)
	if err != nil {
		h.logger.Error("admin: get invitation access", "invitation_id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	allGroups, err := h.apps.ListAllGroups(ctx)
	if err != nil {
		h.logger.Error("admin: list all groups for invitation access page", "invitation_id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	allRoles, err := h.apps.ListAllRoles(ctx)
	if err != nil {
		h.logger.Error("admin: list all roles for invitation access page", "invitation_id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	stagedByApp := make(map[string]*user.InvitationAccess, len(staged))
	for i := range staged {
		stagedByApp[staged[i].AppID] = &staged[i]
	}

	groupsByApp := make(map[string][]*app.Group)
	for _, g := range allGroups {
		groupsByApp[g.AppID] = append(groupsByApp[g.AppID], g)
	}
	rolesByApp := make(map[string][]*app.Role)
	for _, ro := range allRoles {
		rolesByApp[ro.AppID] = append(rolesByApp[ro.AppID], ro)
	}

	apps := make([]invitationAppAccess, len(allApps))
	for i, a := range allApps {
		groupSet := make(map[string]bool)
		roleSet := make(map[string]bool)
		hasAccess := false
		if st, ok := stagedByApp[a.ID]; ok {
			hasAccess = true
			for _, gid := range st.GroupIDs {
				groupSet[gid] = true
			}
			for _, rid := range st.RoleIDs {
				roleSet[rid] = true
			}
		}

		appGroups := groupsByApp[a.ID]
		groups := make([]assignmentOption, len(appGroups))
		for j, g := range appGroups {
			groups[j] = assignmentOption{
				ID:          g.ID,
				Name:        g.Name,
				Description: g.Description,
				Assigned:    groupSet[g.ID],
			}
		}

		appRoles := rolesByApp[a.ID]
		roles := make([]assignmentOption, len(appRoles))
		for j, ro := range appRoles {
			roles[j] = assignmentOption{
				ID:          ro.ID,
				Name:        ro.Name,
				Description: ro.Description,
				Assigned:    roleSet[ro.ID],
			}
		}

		apps[i] = invitationAppAccess{App: a, HasAccess: hasAccess, Groups: groups, Roles: roles}
	}

	h.render(w, r, "admin-invitation-access", invitationAccessData{
		basePage:   h.baseQueryFlash(r, "users"),
		Invitation: inv,
		Apps:       apps,
	})
}

// PostInvitationAccess replaces the access staged on a pending invitation.
func (h *Handler) PostInvitationAccess(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	back := invitationAccessURL(id)

	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, back+"?flash=invite-access-invalid", http.StatusFound)
		return
	}

	inv, err := h.userSvc.GetInvitationByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrInvitationNotFound) {
			http.Redirect(w, r, "/admin/users/invite?flash=invite-not-found", http.StatusFound)
			return
		}
		h.logger.Error("admin: get invitation for saving access", "invitation_id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	access := invitationAccessFromForm(r)
	if err := h.userSvc.SetInvitationAccess(ctx, id, access); err != nil {
		switch {
		case errors.Is(err, user.ErrInvitationAccepted), errors.Is(err, user.ErrInvitationExpired):
			http.Redirect(w, r, "/admin/users/invite?flash=invite-locked", http.StatusFound)
		default:
			// Includes the wrong-app rejection: the store rolls the whole save
			// back, so the previous staging is untouched.
			h.logger.Warn("admin: set invitation access", "invitation_id", id, "error", err)
			http.Redirect(w, r, back+"?flash=invite-access-invalid", http.StatusFound)
		}
		return
	}

	h.logInvitationAccessAudit(r, inv, len(access))
	http.Redirect(w, r, back+"?flash=invite-access-saved", http.StatusFound)
}

// invitationAccessFromForm decodes the repeated app_id, groups.<appID> and
// roles.<appID> values into one entry per ticked app. Group and role values
// belonging to an unticked app are ignored: they cannot be submitted by the
// page, so a save never stages a grant for an app the admin did not tick.
func invitationAccessFromForm(r *http.Request) []user.InvitationAccess {
	ticked := toIDSet(r.Form["app_id"])
	access := make([]user.InvitationAccess, 0, len(ticked))
	for appID := range ticked {
		entry := user.InvitationAccess{AppID: appID}
		for gid := range toIDSet(r.Form["groups."+appID]) {
			entry.GroupIDs = append(entry.GroupIDs, gid)
		}
		for rid := range toIDSet(r.Form["roles."+appID]) {
			entry.RoleIDs = append(entry.RoleIDs, rid)
		}
		sort.Strings(entry.GroupIDs)
		sort.Strings(entry.RoleIDs)
		access = append(access, entry)
	}
	sort.Slice(access, func(i, j int) bool { return access[i].AppID < access[j].AppID })
	return access
}

// logInvitationAccessAudit records a save, along with how many apps are now
// staged. The fixed logAudit shape has nowhere for that count, so the event is
// built here.
func (h *Handler) logInvitationAccessAudit(r *http.Request, inv *user.Invitation, appCount int) {
	actorID := ""
	actorName := ""
	if u, ok := session.UserFromContext(r.Context()); ok && u != nil {
		actorID = u.ID
		actorName = u.Username
	}

	h.audit.Log(r.Context(), &AuditEvent{
		ActorID:    actorID,
		ActorName:  actorName,
		Action:     AuditActionUserInviteAccess,
		TargetType: "invitation",
		TargetID:   inv.ID,
		TargetName: inv.Email,
		Detail:     fmt.Sprintf("%d apps staged", appCount),
		IPAddress:  web.ClientIP(r),
	})
}
