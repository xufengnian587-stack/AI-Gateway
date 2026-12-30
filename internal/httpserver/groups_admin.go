package httpserver

import (
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) handleUserGroupAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/user-groups":
		if c.Request.Method == http.MethodPost {
			s.createUserGroup(c)
		} else {
			s.listUserGroups(c)
		}
		return true
	case "/api/v1/admin/user-groups/options":
		s.userGroupOptions(c)
		return true
	case "/api/v1/admin/user-groups/:id":
		id := PathID(c, "id")
		switch c.Request.Method {
		case http.MethodGet:
			view, err := s.userGroupView(id)
			if err != nil {
				fail(c, http.StatusNotFound, "user_group_not_found", "user group not found")
				return true
			}
			c.JSON(http.StatusOK, view)
		case http.MethodPut, http.MethodPatch:
			s.updateUserGroup(c, id)
		case http.MethodDelete:
			if id == 1 {
				fail(c, http.StatusConflict, "default_user_group_immutable", "default user group cannot be deleted")
				return true
			}
			_, _ = s.store.Exec("DELETE FROM user_group_model_groups WHERE user_group_id = ?", id)
			_, _ = s.store.Exec("DELETE FROM user_groups WHERE id = ?", id)
			c.Status(http.StatusNoContent)
		}
		return true
	}
	return false
}

func (s *Server) listUserGroups(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := "1=1"
	args := []any{}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where += " AND (name LIKE ? OR note LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	if status := strings.TrimSpace(c.Query("status")); status == "enabled" {
		where += " AND enabled = 1"
	} else if status == "disabled" {
		where += " AND enabled = 0"
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM user_groups WHERE "+where, args...).Scan(&total)
	rows, err := s.store.Query("SELECT id FROM user_groups WHERE "+where+" ORDER BY id ASC LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not list user groups")
		return
	}
	defer rows.Close()
	items := make([]any, 0)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			if view, err := s.userGroupView(id); err == nil {
				items = append(items, view)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) userGroupView(id int64) (gin.H, error) {
	var name, note, accessMode, created, updated string
	var enabled, maxConcurrency, apiConcurrency, tokenQuota, isDefault int
	var planID sql.NullInt64
	err := s.store.QueryRow(`SELECT name, enabled, max_concurrency, api_key_max_concurrency, token_quota,
		token_plan_id, note, is_default, created_at, updated_at, model_access_mode
		FROM user_groups WHERE id = ?`, id).
		Scan(&name, &enabled, &maxConcurrency, &apiConcurrency, &tokenQuota, &planID, &note, &isDefault, &created, &updated, &accessMode)
	if err != nil {
		return nil, err
	}
	modelGroups := make([]gin.H, 0)
	rows, _ := s.store.Query(`SELECT g.id, g.name, g.protocol_type,
		(SELECT COUNT(*) FROM model_group_members m WHERE m.model_group_id = g.id)
		FROM user_group_model_groups ug JOIN model_groups g ON g.id = ug.model_group_id
		WHERE ug.user_group_id = ? ORDER BY g.id`, id)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var groupID int64
			var name, protocol string
			var modelCount int
			if rows.Scan(&groupID, &name, &protocol, &modelCount) == nil {
				modelGroups = append(modelGroups, gin.H{"id": groupID, "name": name, "protocolType": protocol, "modelCount": modelCount})
			}
		}
	}
	var plan any
	if planID.Valid {
		var planName, planPeriod string
		var planLimit int64
		if s.store.QueryRow("SELECT name, period, token_limit FROM token_plans WHERE id = ?", planID.Int64).
			Scan(&planName, &planPeriod, &planLimit) == nil {
			plan = gin.H{"id": planID.Int64, "name": planName, "period": planPeriod, "limit": planLimit}
		}
	}
	return gin.H{
		"id": id, "name": name, "enabled": enabled != 0, "isDefault": isDefault != 0,
		"maxConcurrency": maxConcurrency, "apiKeyMaxConcurrency": apiConcurrency,
		"tokenQuota": tokenQuota, "tokenPlanId": nullableInt(planID), "tokenPlan": plan,
		"modelGroups": modelGroups, "modelAccessMode": accessMode, "note": note,
		"createdAt": created, "updatedAt": updated,
	}, nil
}

func (s *Server) userGroupOptions(c *gin.Context) {
	rows, _ := s.store.Query("SELECT id, name, enabled, is_default FROM user_groups ORDER BY is_default DESC, id ASC")
	if rows == nil {
		c.JSON(http.StatusOK, gin.H{"items": []any{}, "truncated": false})
		return
	}
	defer rows.Close()
	items := make([]gin.H, 0)
	for rows.Next() {
		var id int64
		var name string
		var enabled, isDefault int
		if rows.Scan(&id, &name, &enabled, &isDefault) == nil {
			items = append(items, gin.H{"id": id, "name": name, "enabled": enabled != 0, "isDefault": isDefault != 0})
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "truncated": false})
}

func (s *Server) createUserGroup(c *gin.Context) {
	var payload struct {
		Name                 string  `json:"name"`
		Enabled              *bool   `json:"enabled"`
		MaxConcurrency       int     `json:"maxConcurrency"`
		APIKeyMaxConcurrency int     `json:"apiKeyMaxConcurrency"`
		TokenQuota           int64   `json:"tokenQuota"`
		TokenPlanID          *int64  `json:"tokenPlanId"`
		ModelGroups          []int64 `json:"modelGroups"`
		ModelGroupIDs        []int64 `json:"modelGroupIds"`
		ModelAccessMode      string  `json:"modelAccessMode"`
		Note                 string  `json:"note"`
		IsDefault            bool    `json:"isDefault"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	payload.Name = strings.TrimSpace(payload.Name)
	if payload.Name == "" {
		fail(c, http.StatusBadRequest, "invalid_name", "group name is required")
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.ModelAccessMode == "" {
		payload.ModelAccessMode = "legacy"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if payload.IsDefault {
		_, _ = s.store.Exec("UPDATE user_groups SET is_default = 0")
	}
	result, err := s.store.Exec(`INSERT INTO user_groups
		(name, enabled, max_concurrency, api_key_max_concurrency, token_quota, token_plan_id, note, is_default, created_at, updated_at, model_access_mode)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		payload.Name, boolInt(enabled), payload.MaxConcurrency, payload.APIKeyMaxConcurrency, payload.TokenQuota,
		nullableIntValue(payload.TokenPlanID), payload.Note, boolInt(payload.IsDefault), now, now, payload.ModelAccessMode)
	if err != nil {
		fail(c, http.StatusConflict, "user_group_name_conflict", "user group name already exists")
		return
	}
	id, _ := result.LastInsertId()
	if len(payload.ModelGroups) == 0 && len(payload.ModelGroupIDs) > 0 {
		payload.ModelGroups = payload.ModelGroupIDs
	}
	s.replaceUserGroupModels(id, payload.ModelGroups)
	view, _ := s.userGroupView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) updateUserGroup(c *gin.Context, id int64) {
	current, err := s.userGroupView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "user_group_not_found", "user group not found")
		return
	}
	var payload struct {
		Name                 *string  `json:"name"`
		Enabled              *bool    `json:"enabled"`
		MaxConcurrency       *int     `json:"maxConcurrency"`
		APIKeyMaxConcurrency *int     `json:"apiKeyMaxConcurrency"`
		TokenQuota           *int64   `json:"tokenQuota"`
		TokenPlanID          *int64   `json:"tokenPlanId"`
		ModelGroups          *[]int64 `json:"modelGroups"`
		ModelGroupIDs        *[]int64 `json:"modelGroupIds"`
		ModelAccessMode      *string  `json:"modelAccessMode"`
		Note                 *string  `json:"note"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	name := current["name"].(string)
	if payload.Name != nil {
		name = *payload.Name
	}
	enabled := current["enabled"].(bool)
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	maxConcurrency := current["maxConcurrency"].(int)
	if payload.MaxConcurrency != nil {
		maxConcurrency = *payload.MaxConcurrency
	}
	apiConcurrency := current["apiKeyMaxConcurrency"].(int)
	if payload.APIKeyMaxConcurrency != nil {
		apiConcurrency = *payload.APIKeyMaxConcurrency
	}
	tokenQuota := int64(current["tokenQuota"].(int))
	if payload.TokenQuota != nil {
		tokenQuota = *payload.TokenQuota
	}
	tokenPlan := any(current["tokenPlanId"])
	if payload.TokenPlanID != nil {
		tokenPlan = nullableIntValue(payload.TokenPlanID)
	}
	accessMode := current["modelAccessMode"].(string)
	if payload.ModelAccessMode != nil {
		accessMode = *payload.ModelAccessMode
	}
	note := current["note"].(string)
	if payload.Note != nil {
		note = *payload.Note
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.store.Exec(`UPDATE user_groups SET name = ?, enabled = ?, max_concurrency = ?,
		api_key_max_concurrency = ?, token_quota = ?, token_plan_id = ?, note = ?, updated_at = ?, model_access_mode = ?
		WHERE id = ?`, name, boolInt(enabled), maxConcurrency, apiConcurrency, tokenQuota, tokenPlan, note, now, accessMode, id)
	if err != nil {
		fail(c, http.StatusConflict, "user_group_update_failed", "could not update user group")
		return
	}
	if payload.ModelGroups != nil {
		s.replaceUserGroupModels(id, *payload.ModelGroups)
	} else if payload.ModelGroupIDs != nil {
		s.replaceUserGroupModels(id, *payload.ModelGroupIDs)
	}
	view, _ := s.userGroupView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) replaceUserGroupModels(groupID int64, models []int64) {
	_, _ = s.store.Exec("DELETE FROM user_group_model_groups WHERE user_group_id = ?", groupID)
	for _, modelGroupID := range models {
		_, _ = s.store.Exec("INSERT OR IGNORE INTO user_group_model_groups(user_group_id, model_group_id) VALUES (?, ?)", groupID, modelGroupID)
	}
}

func nullableInt(value sql.NullInt64) any {
	if value.Valid {
		return value.Int64
	}
	return nil
}

func nullableIntValue(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func (s *Server) lookupName(table string, id int64) string {
	return s.lookupNameColumn(table, id, "name")
}

func (s *Server) lookupNameColumn(table string, id int64, column string) string {
	switch table + "." + column {
	case "token_plans.name", "model_groups.name", "upstream_accounts.name", "user_groups.name", "api_keys.name",
		"users.username", "content_policy_groups.name", "content_masking_custom_rules.name", "upstream_accounts.provider":
	default:
		return ""
	}
	if id <= 0 {
		return ""
	}
	var name string
	_ = s.store.QueryRow("SELECT "+column+" FROM "+table+" WHERE id = ?", id).Scan(&name)
	return name
}
