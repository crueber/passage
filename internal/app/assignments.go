package app

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Assignment queries. Membership is flat: users hold groups and roles
// directly (user_app_groups, user_app_roles), and roles contain groups
// (app_role_groups). Effective groups are resolved at read time.

// AssignGroupToRole adds a group to a role. Both must belong to the same
// app; the check happens in the service layer before calling this.
// Uses INSERT OR IGNORE to be idempotent.
func (s *SQLiteStore) AssignGroupToRole(ctx context.Context, roleID, groupID string) error {
	const query = `INSERT OR IGNORE INTO app_role_groups (role_id, group_id, created_at) VALUES (?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, query, roleID, groupID, time.Now().UTC()); err != nil {
		return fmt.Errorf("app store assign group to role: %w", err)
	}
	return nil
}

// UnassignGroupFromRole removes a group from a role.
func (s *SQLiteStore) UnassignGroupFromRole(ctx context.Context, roleID, groupID string) error {
	const query = `DELETE FROM app_role_groups WHERE role_id = ? AND group_id = ?`
	if _, err := s.db.ExecContext(ctx, query, roleID, groupID); err != nil {
		return fmt.Errorf("app store unassign group from role: %w", err)
	}
	return nil
}

// ListGroupsForRole returns the groups assigned to a role, ordered by name.
func (s *SQLiteStore) ListGroupsForRole(ctx context.Context, roleID string) ([]*Group, error) {
	const query = `
		SELECT ` + aliasedNamedColumns + ` FROM app_groups g
		JOIN app_role_groups rg ON rg.group_id = g.id
		WHERE rg.role_id = ? ORDER BY g.name`
	return s.queryUserGroups(ctx, query, roleID)
}

// ListRoleGroupsByApp returns all role->group memberships for an app in a
// single query, keyed by role ID with groups ordered by name.
func (s *SQLiteStore) ListRoleGroupsByApp(ctx context.Context, appID string) (map[string][]*Group, error) {
	const query = `
		SELECT rg.role_id, ` + aliasedNamedColumns + `
		FROM app_role_groups rg
		JOIN app_groups g ON g.id = rg.group_id
		JOIN app_roles r ON r.id = rg.role_id
		WHERE r.app_id = ? AND g.app_id = ?
		ORDER BY g.name`
	rows, err := s.db.QueryContext(ctx, query, appID, appID)
	if err != nil {
		return nil, fmt.Errorf("app store list role groups by app: %w", err)
	}
	defer rows.Close()

	out := make(map[string][]*Group)
	for rows.Next() {
		var roleID string
		var g Group
		if err := rows.Scan(&roleID, &g.ID, &g.AppID, &g.Name, &g.Description, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, fmt.Errorf("app store list role groups by app scan: %w", err)
		}
		out[roleID] = append(out[roleID], &g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("app store list role groups by app rows: %w", err)
	}
	return out, nil
}

// ListUserAssignments loads a user's direct groups, role-inherited groups, and
// roles across every app in three flat queries.
func (s *SQLiteStore) ListUserAssignments(ctx context.Context, userID string) (*UserAssignments, error) {
	res := &UserAssignments{
		DirectGroups:    make(map[string]map[string]bool),
		InheritedGroups: make(map[string]map[string]bool),
		Roles:           make(map[string]map[string]bool),
	}

	loadPairs := func(label, query string, dst map[string]map[string]bool) error {
		rows, err := s.db.QueryContext(ctx, query, userID)
		if err != nil {
			return fmt.Errorf("app store list user %s: %w", label, err)
		}
		defer rows.Close()
		for rows.Next() {
			var appID, itemID string
			if err := rows.Scan(&appID, &itemID); err != nil {
				return fmt.Errorf("app store list user %s scan: %w", label, err)
			}
			if dst[appID] == nil {
				dst[appID] = make(map[string]bool)
			}
			dst[appID][itemID] = true
		}
		return rows.Err()
	}

	if err := loadPairs("direct groups", `
		SELECT ug.app_id, ug.group_id
		FROM user_app_groups ug
		JOIN app_groups g ON g.id = ug.group_id AND g.app_id = ug.app_id
		WHERE ug.user_id = ?`, res.DirectGroups); err != nil {
		return nil, err
	}
	if err := loadPairs("inherited groups", `
		SELECT DISTINCT ur.app_id, g.id
		FROM user_app_roles ur
		JOIN app_role_groups rg ON rg.role_id = ur.role_id
		JOIN app_groups g ON g.id = rg.group_id AND g.app_id = ur.app_id
		WHERE ur.user_id = ?`, res.InheritedGroups); err != nil {
		return nil, err
	}
	if err := loadPairs("roles", `
		SELECT ur.app_id, ur.role_id
		FROM user_app_roles ur
		JOIN app_roles r ON r.id = ur.role_id AND r.app_id = ur.app_id
		WHERE ur.user_id = ?`, res.Roles); err != nil {
		return nil, err
	}
	return res, nil
}

// AssignUserGroup grants a user a direct group within an app.
// Uses INSERT OR IGNORE to be idempotent.
func (s *SQLiteStore) AssignUserGroup(ctx context.Context, userID, appID, groupID string) error {
	const query = `INSERT OR IGNORE INTO user_app_groups (user_id, app_id, group_id, created_at) VALUES (?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, query, userID, appID, groupID, time.Now().UTC()); err != nil {
		return fmt.Errorf("app store assign user group: %w", err)
	}
	return nil
}

// UnassignUserGroup removes a user's direct group within an app. Inherited
// groups (via roles) are unaffected — they are not stored per user.
func (s *SQLiteStore) UnassignUserGroup(ctx context.Context, userID, appID, groupID string) error {
	const query = `DELETE FROM user_app_groups WHERE user_id = ? AND app_id = ? AND group_id = ?`
	if _, err := s.db.ExecContext(ctx, query, userID, appID, groupID); err != nil {
		return fmt.Errorf("app store unassign user group: %w", err)
	}
	return nil
}

// ListUserDirectGroups returns the groups a user is directly assigned within
// an app, ordered by name. Role-inherited groups are not included.
func (s *SQLiteStore) ListUserDirectGroups(ctx context.Context, userID, appID string) ([]*Group, error) {
	const query = `
		SELECT ` + aliasedNamedColumns + ` FROM app_groups g
		JOIN user_app_groups ug ON ug.group_id = g.id AND g.app_id = ug.app_id
		WHERE ug.user_id = ? AND ug.app_id = ? ORDER BY g.name`
	return s.queryUserGroups(ctx, query, userID, appID)
}

// ListUserInheritedGroups returns the groups a user inherits through the
// roles they hold within an app, ordered by name. Direct assignments are
// not included.
func (s *SQLiteStore) ListUserInheritedGroups(ctx context.Context, userID, appID string) ([]*Group, error) {
	const query = `
		SELECT DISTINCT ` + aliasedNamedColumns + ` FROM app_groups g
		JOIN app_role_groups rg ON rg.group_id = g.id
		JOIN user_app_roles ur ON ur.role_id = rg.role_id AND g.app_id = ur.app_id
		WHERE ur.user_id = ? AND ur.app_id = ? ORDER BY g.name`
	return s.queryUserGroups(ctx, query, userID, appID)
}

// queryUserGroups scans group rows from an assignment join query.
func (s *SQLiteStore) queryUserGroups(ctx context.Context, query string, args ...any) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("app store query user groups: %w", err)
	}
	defer rows.Close()

	var groups []*Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.AppID, &g.Name, &g.Description, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, fmt.Errorf("app store query user groups scan: %w", err)
		}
		groups = append(groups, &g)
	}
	return groups, rows.Err()
}

// AssignUserRole grants a user a role within an app.
// Uses INSERT OR IGNORE to be idempotent.
func (s *SQLiteStore) AssignUserRole(ctx context.Context, userID, appID, roleID string) error {
	const query = `INSERT OR IGNORE INTO user_app_roles (user_id, app_id, role_id, created_at) VALUES (?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, query, userID, appID, roleID, time.Now().UTC()); err != nil {
		return fmt.Errorf("app store assign user role: %w", err)
	}
	return nil
}

// UnassignUserRole removes a user's role within an app.
func (s *SQLiteStore) UnassignUserRole(ctx context.Context, userID, appID, roleID string) error {
	const query = `DELETE FROM user_app_roles WHERE user_id = ? AND app_id = ? AND role_id = ?`
	if _, err := s.db.ExecContext(ctx, query, userID, appID, roleID); err != nil {
		return fmt.Errorf("app store unassign user role: %w", err)
	}
	return nil
}

// ListUserRoles returns the roles a user holds within an app, ordered by name.
func (s *SQLiteStore) ListUserRoles(ctx context.Context, userID, appID string) ([]*Role, error) {
	const query = `
		SELECT r.id, r.app_id, r.name, r.description, r.created_at, r.updated_at
		FROM app_roles r
		JOIN user_app_roles ur ON ur.role_id = r.id AND r.app_id = ur.app_id
		WHERE ur.user_id = ? AND ur.app_id = ? ORDER BY r.name`
	rows, err := s.db.QueryContext(ctx, query, userID, appID)
	if err != nil {
		return nil, fmt.Errorf("app store list user roles: %w", err)
	}
	defer rows.Close()

	var roles []*Role
	for rows.Next() {
		var ro Role
		if err := rows.Scan(&ro.ID, &ro.AppID, &ro.Name, &ro.Description, &ro.CreatedAt, &ro.UpdatedAt); err != nil {
			return nil, fmt.Errorf("app store list user roles scan: %w", err)
		}
		roles = append(roles, &ro)
	}
	return roles, rows.Err()
}

// aliasedNamedColumns mirrors selectNamedColumns with the "g." table alias
// for join queries against app_groups.
const aliasedNamedColumns = `g.id, g.app_id, g.name, g.description, g.created_at, g.updated_at`

// UserRoleNames returns the names of the roles a user holds within an app.
func (s *SQLiteStore) UserRoleNames(ctx context.Context, userID, appID string) ([]string, error) {
	const query = `
		SELECT r.name FROM app_roles r
		JOIN user_app_roles ur ON ur.role_id = r.id AND r.app_id = ur.app_id
		WHERE ur.user_id = ? AND ur.app_id = ? ORDER BY r.name`
	return s.stringList(ctx, "user role names", query, userID, appID)
}

// EffectiveGroupNames returns the names of a user's effective groups within
// an app: direct groups plus the groups of every role the user holds,
// deduplicated and ordered by name. This is the set embedded in OIDC claims.
func (s *SQLiteStore) EffectiveGroupNames(ctx context.Context, userID, appID string) ([]string, error) {
	const query = `
		SELECT g.name FROM app_groups g
		JOIN user_app_groups ug ON ug.group_id = g.id AND g.app_id = ug.app_id
		WHERE ug.user_id = ? AND ug.app_id = ?
		UNION
		SELECT g.name FROM app_groups g
		JOIN app_role_groups rg ON rg.group_id = g.id
		JOIN user_app_roles ur ON ur.role_id = rg.role_id AND g.app_id = ur.app_id
		WHERE ur.user_id = ? AND ur.app_id = ?
		ORDER BY 1`
	return s.stringList(ctx, "effective group names", query, userID, appID, userID, appID)
}

// stringList scans a single text column from a query.
func (s *SQLiteStore) stringList(ctx context.Context, label, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("app store %s: %w", label, err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("app store %s scan: %w", label, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// TokenAssignments returns the names of a user's roles and effective groups
// within an app, normalized to non-nil slices.
func (s *SQLiteStore) TokenAssignments(ctx context.Context, userID, appID string) (roles, groups []string, err error) {
	if roles, err = s.UserRoleNames(ctx, userID, appID); err != nil {
		return nil, nil, fmt.Errorf("app store token assignments roles: %w", err)
	}
	if groups, err = s.EffectiveGroupNames(ctx, userID, appID); err != nil {
		return nil, nil, fmt.Errorf("app store token assignments groups: %w", err)
	}
	if roles == nil {
		roles = []string{}
	}
	if groups == nil {
		groups = []string{}
	}
	return roles, groups, nil
}

// ListAppGrantsForUser returns all apps the given user has access to along with
// their role names and effective group names in O(1) SQL queries.
func (s *SQLiteStore) ListAppGrantsForUser(ctx context.Context, userID string) ([]*UserAppGrant, error) {
	const appsQuery = `
		SELECT ` + selectAppColumnsAliased + `, uaa.created_at
		FROM apps a
		INNER JOIN user_app_access uaa ON uaa.app_id = a.id
		WHERE uaa.user_id = ?
		ORDER BY a.name`

	rows, err := s.db.QueryContext(ctx, appsQuery, userID)
	if err != nil {
		return nil, fmt.Errorf("app store list app grants for user: %w", err)
	}
	defer rows.Close()

	var grants []*UserAppGrant
	for rows.Next() {
		a, grantedAt, err := scanAppWithTime(rows)
		if err != nil {
			return nil, fmt.Errorf("app store list app grants for user scan: %w", err)
		}
		grants = append(grants, &UserAppGrant{
			App:       a,
			Roles:     []string{},
			Groups:    []string{},
			GrantedAt: grantedAt,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("app store list app grants for user rows: %w", err)
	}
	if len(grants) == 0 {
		return grants, nil
	}

	rolesByApp, err := s.stringMapByKey(ctx, "user app roles", `
		SELECT ur.app_id, r.name
		FROM user_app_roles ur
		JOIN app_roles r ON r.id = ur.role_id AND r.app_id = ur.app_id
		WHERE ur.user_id = ?
		ORDER BY r.name`, userID)
	if err != nil {
		return nil, err
	}

	groupsByApp, err := s.stringMapByKey(ctx, "user app groups", `
		SELECT ug.app_id, g.name
		FROM app_groups g
		JOIN user_app_groups ug ON ug.group_id = g.id AND g.app_id = ug.app_id
		WHERE ug.user_id = ?
		UNION
		SELECT ur.app_id, g.name
		FROM app_groups g
		JOIN app_role_groups rg ON rg.group_id = g.id
		JOIN user_app_roles ur ON ur.role_id = rg.role_id AND g.app_id = ur.app_id
		WHERE ur.user_id = ?
		ORDER BY 2`, userID, userID)
	if err != nil {
		return nil, err
	}

	for _, g := range grants {
		if r := rolesByApp[g.App.ID]; len(r) > 0 {
			g.Roles = r
		}
		if gr := groupsByApp[g.App.ID]; len(gr) > 0 {
			g.Groups = gr
		}
	}
	return grants, nil
}

// ListUserGrantsForApp returns all users with access to appID along with their
// role names and effective group names in O(1) SQL queries.
func (s *SQLiteStore) ListUserGrantsForApp(ctx context.Context, appID string) ([]*AppUserGrant, error) {
	accesses, err := s.ListUsersWithAccess(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("app store list user grants for app: %w", err)
	}
	if len(accesses) == 0 {
		return nil, nil
	}

	rolesByUser, err := s.stringMapByKey(ctx, "app user roles", `
		SELECT ur.user_id, r.name
		FROM user_app_roles ur
		JOIN app_roles r ON r.id = ur.role_id AND r.app_id = ur.app_id
		WHERE ur.app_id = ?
		ORDER BY r.name`, appID)
	if err != nil {
		return nil, err
	}

	groupsByUser, err := s.stringMapByKey(ctx, "app user groups", `
		SELECT ug.user_id, g.name
		FROM app_groups g
		JOIN user_app_groups ug ON ug.group_id = g.id AND g.app_id = ug.app_id
		WHERE ug.app_id = ?
		UNION
		SELECT ur.user_id, g.name
		FROM app_groups g
		JOIN app_role_groups rg ON rg.group_id = g.id
		JOIN user_app_roles ur ON ur.role_id = rg.role_id AND g.app_id = ur.app_id
		WHERE ur.app_id = ?
		ORDER BY 2`, appID, appID)
	if err != nil {
		return nil, err
	}

	grants := make([]*AppUserGrant, 0, len(accesses))
	for _, ua := range accesses {
		roles := rolesByUser[ua.UserID]
		if roles == nil {
			roles = []string{}
		}
		groups := groupsByUser[ua.UserID]
		if groups == nil {
			groups = []string{}
		}
		grants = append(grants, &AppUserGrant{
			UserID:    ua.UserID,
			Roles:     roles,
			Groups:    groups,
			GrantedAt: ua.CreatedAt,
		})
	}
	return grants, nil
}

func (s *SQLiteStore) stringMapByKey(ctx context.Context, label, query string, args ...any) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("app store %s: %w", label, err)
	}
	defer rows.Close()

	out := make(map[string][]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("app store %s scan: %w", label, err)
		}
		out[k] = append(out[k], v)
	}
	return out, rows.Err()
}

func scanAppWithTime(s appScanner) (*App, time.Time, error) {
	var a App
	var isActive int
	var oauthEnabled int
	var bclSessionRequired int
	var adminOnly int
	var clientID sql.NullString
	var clientSecretHash sql.NullString
	var redirectURIsRaw string
	var scopesRaw string
	var resourcesRaw string
	var grantedAt time.Time
	err := s.Scan(
		&a.ID, &a.Slug, &a.Name, &a.Description, &a.HostPattern, &a.DefaultURL,
		&isActive, &a.SessionDurationHours, &a.CreatedAt, &a.UpdatedAt,
		&clientID, &clientSecretHash, &redirectURIsRaw, &oauthEnabled,
		&scopesRaw, &resourcesRaw,
		&a.BackchannelLogoutURI, &bclSessionRequired,
		&a.RequiredGroup, &a.RequiredRole, &a.AllowedCIDRs, &adminOnly,
		&a.AllowedHours, &a.AllowedDays,
		&grantedAt,
	)
	if err != nil {
		return nil, time.Time{}, err
	}
	populateAppFlags(&a, isActive, oauthEnabled, bclSessionRequired, adminOnly, clientID, clientSecretHash, redirectURIsRaw, scopesRaw, resourcesRaw)
	return &a, grantedAt, nil
}
