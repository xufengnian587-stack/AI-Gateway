package httpserver

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

func (s *Server) handleModelGroupAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/model-groups":
		if c.Request.Method == http.MethodPost {
			s.createModelGroup(c)
		} else {
			s.listModelGroups(c)
		}
		return true
	case "/api/v1/admin/model-groups/options":
		s.modelGroupOptions(c)
		return true
	case "/api/v1/admin/model-groups/:id":
		id := PathID(c, "id")
		switch c.Request.Method {
		case http.MethodGet:
			view, err := s.modelGroupView(id)
			if err != nil {
				fail(c, http.StatusNotFound, "model_group_not_found", "model group not found")
				return true
			}
			c.JSON(http.StatusOK, view)
		case http.MethodPut:
			s.updateModelGroup(c, id)
		case http.MethodDelete:
			if s.modelGroupReferenced(id) {
				fail(c, http.StatusConflict, "model_group_in_use", "model group is referenced by routing or access settings")
				return true
			}
			_, _ = s.store.Exec("DELETE FROM model_group_members WHERE model_group_id = ?", id)
			_, _ = s.store.Exec("DELETE FROM user_group_model_groups WHERE model_group_id = ?", id)
			_, _ = s.store.Exec("DELETE FROM model_groups WHERE id = ?", id)
			c.Status(http.StatusNoContent)
		}
		return true
	}
	return false
}

func (s *Server) listModelGroups(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where, args := "1=1", []any{}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where += " AND (name LIKE ? OR note LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	if protocol := strings.TrimSpace(c.Query("protocolType")); protocol != "" {
		where += " AND protocol_type = ?"
		args = append(args, protocol)
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM model_groups WHERE "+where, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM model_groups WHERE "+where+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	if rows == nil {
		c.JSON(http.StatusOK, gin.H{"items": []any{}, "page": page, "pageSize": pageSize, "total": 0})
		return
	}
	defer rows.Close()
	items := make([]any, 0)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			if view, err := s.modelGroupView(id); err == nil {
				items = append(items, view)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) modelGroupView(id int64) (gin.H, error) {
	var name, protocol, note, created, updated string
	err := s.store.QueryRow("SELECT name, protocol_type, note, created_at, updated_at FROM model_groups WHERE id = ?", id).
		Scan(&name, &protocol, &note, &created, &updated)
	if err != nil {
		return nil, err
	}
	models := make([]string, 0)
	rows, _ := s.store.Query("SELECT request_model_name FROM model_group_members WHERE model_group_id = ? ORDER BY sort, id", id)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var model string
			if rows.Scan(&model) == nil {
				models = append(models, model)
			}
		}
	}
	return gin.H{"id": id, "name": name, "protocolType": protocol, "models": models, "note": note, "createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) modelGroupOptions(c *gin.Context) {
	where, args := "1=1", []any{}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where += " AND g.name LIKE ?"
		args = append(args, "%"+keyword+"%")
	}
	if protocol := strings.TrimSpace(c.Query("protocolType")); protocol != "" {
		where += " AND g.protocol_type = ?"
		args = append(args, protocol)
	}
	rows, _ := s.store.Query(`SELECT g.id, g.name, g.protocol_type,
		(SELECT COUNT(*) FROM model_group_members m WHERE m.model_group_id = g.id)
		FROM model_groups g WHERE `+where+` ORDER BY g.name LIMIT 1001`, args...)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var modelCount int
			var name, protocol string
			if rows.Scan(&id, &name, &protocol, &modelCount) == nil {
				items = append(items, gin.H{"id": id, "name": name, "protocolType": protocol, "modelCount": modelCount})
			}
		}
	}
	truncated := len(items) > 1000
	if truncated {
		items = items[:1000]
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "truncated": truncated})
}

func (s *Server) createModelGroup(c *gin.Context) {
	var payload struct {
		Name         string   `json:"name"`
		ProtocolType string   `json:"protocolType"`
		Models       []string `json:"models"`
		Note         string   `json:"note"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" {
		fail(c, http.StatusBadRequest, "invalid_name", "name is required")
		return
	}
	if payload.ProtocolType == "" {
		payload.ProtocolType = "text"
	}
	if message := validateModelGroup(payload.ProtocolType, payload.Models); message != "" {
		fail(c, http.StatusBadRequest, "invalid_model_group", message)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.store.Exec("INSERT INTO model_groups(name, protocol_type, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		payload.Name, payload.ProtocolType, payload.Note, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "model_group_name_conflict", "model group name already exists")
		return
	}
	id, _ := result.LastInsertId()
	s.replaceModelGroupModels(id, payload.Models)
	view, _ := s.modelGroupView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) updateModelGroup(c *gin.Context, id int64) {
	current, err := s.modelGroupView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "model_group_not_found", "model group not found")
		return
	}
	var payload struct {
		Name         *string   `json:"name"`
		ProtocolType *string   `json:"protocolType"`
		Models       *[]string `json:"models"`
		Note         *string   `json:"note"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	name := current["name"].(string)
	if payload.Name != nil {
		name = *payload.Name
	}
	protocol := current["protocolType"].(string)
	if payload.ProtocolType != nil {
		protocol = *payload.ProtocolType
	}
	note := current["note"].(string)
	if payload.Note != nil {
		note = *payload.Note
	}
	models := current["models"].([]string)
	if payload.Models != nil {
		models = *payload.Models
	}
	if message := validateModelGroup(protocol, models); message != "" {
		fail(c, http.StatusBadRequest, "invalid_model_group", message)
		return
	}
	_, err = s.store.Exec("UPDATE model_groups SET name = ?, protocol_type = ?, note = ?, updated_at = ? WHERE id = ?",
		name, protocol, note, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		fail(c, http.StatusConflict, "model_group_update_failed", "could not update model group")
		return
	}
	if payload.Models != nil {
		s.replaceModelGroupModels(id, *payload.Models)
	}
	view, _ := s.modelGroupView(id)
	c.JSON(http.StatusOK, view)
}

func validateModelGroup(protocol string, models []string) string {
	valid := map[string]bool{"text": true, "image": true, "embedding": true, "rerank": true,
		"transcription": true, "speech": true, "realtime": true, "decision": true}
	if !valid[protocol] {
		return "protocolType is invalid"
	}
	if len(models) == 0 || len(models) > 100 {
		return "a model group must contain 1 to 100 models"
	}
	seen := map[string]bool{}
	for _, model := range models {
		if strings.TrimSpace(model) == "" || len(model) > 255 || seen[model] {
			return "model names must be non-empty, unique and at most 255 characters"
		}
		seen[model] = true
	}
	return ""
}

func (s *Server) modelGroupReferenced(id int64) bool {
	for _, key := range []string{"smart_routing.policy", "smart_routing.decision_service", "smart_routing.decision_service.jev"} {
		raw := s.setting(key)
		if raw == "" {
			continue
		}
		var value map[string]any
		if json.Unmarshal([]byte(raw), &value) != nil {
			continue
		}
		for _, field := range []string{"simpleModelGroupID", "complexModelGroupID", "fallbackModelGroupID"} {
			if int64(intValue(value[field])) == id {
				return true
			}
		}
		if targets, ok := value["targets"].([]any); ok {
			for _, target := range targets {
				if object, ok := target.(map[string]any); ok && int64(intValue(object["modelGroupID"])) == id {
					return true
				}
			}
		}
		if overrides, ok := value["targetOverrides"].([]any); ok {
			for _, target := range overrides {
				if object, ok := target.(map[string]any); ok && int64(intValue(object["modelGroupID"])) == id {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) replaceModelGroupModels(id int64, models []string) {
	_, _ = s.store.Exec("DELETE FROM model_group_members WHERE model_group_id = ?", id)
	for index, model := range models {
		_, _ = s.store.Exec("INSERT OR IGNORE INTO model_group_members(model_group_id, request_model_name, sort) VALUES (?, ?, ?)", id, model, index+1)
	}
}

func (s *Server) handleTokenPlanAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/token-plans":
		if c.Request.Method == http.MethodPost {
			s.createTokenPlan(c)
		} else {
			s.listTokenPlans(c)
		}
		return true
	case "/api/v1/admin/token-plans/:id":
		id := PathID(c, "id")
		switch c.Request.Method {
		case http.MethodGet:
			view, err := s.tokenPlanView(id)
			if err != nil {
				fail(c, http.StatusNotFound, "token_plan_not_found", "token plan not found")
				return true
			}
			c.JSON(http.StatusOK, view)
		case http.MethodPut:
			s.updateTokenPlan(c, id)
		case http.MethodDelete:
			_, _ = s.store.Exec("UPDATE user_groups SET token_plan_id = NULL WHERE token_plan_id = ?", id)
			_, _ = s.store.Exec("DELETE FROM token_plans WHERE id = ?", id)
			c.Status(http.StatusNoContent)
		}
		return true
	}
	return false
}

func (s *Server) listTokenPlans(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where, args := "1=1", []any{}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where += " AND (name LIKE ? OR note LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM token_plans WHERE "+where, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM token_plans WHERE "+where+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.tokenPlanView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) tokenPlanView(id int64) (gin.H, error) {
	var name, note, period, created, updated string
	var limit int64
	err := s.store.QueryRow("SELECT name, note, period, token_limit, created_at, updated_at FROM token_plans WHERE id = ?", id).
		Scan(&name, &note, &period, &limit, &created, &updated)
	if err != nil {
		return nil, err
	}
	var groups int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM user_groups WHERE token_plan_id = ?", id).Scan(&groups)
	return gin.H{"id": id, "name": name, "note": note, "period": period, "limit": limit, "groupCount": groups, "createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) createTokenPlan(c *gin.Context) {
	var payload struct {
		Name       string `json:"name"`
		Note       string `json:"note"`
		Period     string `json:"period"`
		TokenLimit int64  `json:"tokenLimit"`
		Limit      int64  `json:"limit"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Limit > 0 {
		payload.TokenLimit = payload.Limit
	}
	if payload.Name == "" || payload.TokenLimit <= 0 {
		fail(c, http.StatusBadRequest, "invalid_token_plan", "name and tokenLimit are required")
		return
	}
	if payload.Period == "" {
		payload.Period = "30d"
	}
	if payload.Period != "6h" && payload.Period != "7d" && payload.Period != "30d" {
		fail(c, http.StatusBadRequest, "invalid_period", "period must be 6h, 7d or 30d")
		return
	}
	if len([]rune(payload.Name)) > 64 || len([]rune(payload.Note)) > 255 {
		fail(c, http.StatusBadRequest, "invalid_token_plan", "name or note is too long")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.store.Exec("INSERT INTO token_plans(name, note, period, token_limit, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		payload.Name, payload.Note, payload.Period, payload.TokenLimit, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "token_plan_name_conflict", "token plan name already exists")
		return
	}
	id, _ := result.LastInsertId()
	view, _ := s.tokenPlanView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) updateTokenPlan(c *gin.Context, id int64) {
	current, err := s.tokenPlanView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "token_plan_not_found", "token plan not found")
		return
	}
	var payload struct {
		Name       *string `json:"name"`
		Note       *string `json:"note"`
		Period     *string `json:"period"`
		TokenLimit *int64  `json:"tokenLimit"`
		Limit      *int64  `json:"limit"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	name, note, period := current["name"].(string), current["note"].(string), current["period"].(string)
	limit := current["limit"].(int64)
	if payload.Name != nil {
		name = *payload.Name
	}
	if payload.Note != nil {
		note = *payload.Note
	}
	if payload.Period != nil {
		period = *payload.Period
	}
	if payload.TokenLimit != nil {
		limit = *payload.TokenLimit
	}
	if payload.Limit != nil {
		limit = *payload.Limit
	}
	if period != "6h" && period != "7d" && period != "30d" || limit <= 0 || len([]rune(name)) > 64 || len([]rune(note)) > 255 {
		fail(c, http.StatusBadRequest, "invalid_token_plan", "period, limit, name or note is invalid")
		return
	}
	_, _ = s.store.Exec("UPDATE token_plans SET name = ?, note = ?, period = ?, token_limit = ?, updated_at = ? WHERE id = ?",
		name, note, period, limit, time.Now().UTC().Format(time.RFC3339Nano), id)
	view, _ := s.tokenPlanView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) handleAccessTokenAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/access-tokens":
		if c.Request.Method == http.MethodPost {
			s.createAccessToken(c, identity)
		} else {
			s.listAccessTokens(c)
		}
		return true
	case "/api/v1/admin/access-tokens/:id":
		s.accessTokenItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/access-tokens/:id/enable", "/api/v1/admin/access-tokens/:id/disable":
		id := PathID(c, "id")
		disabled := 1
		if strings.HasSuffix(c.FullPath(), "/enable") {
			disabled = 0
		}
		_, _ = s.store.Exec("UPDATE access_tokens SET disabled = ?, updated_at = ? WHERE id = ?", disabled, time.Now().UTC().Format(time.RFC3339Nano), id)
		view, err := s.accessTokenView(id)
		if err != nil {
			fail(c, http.StatusNotFound, "access_token_not_found", "access token not found")
			return true
		}
		c.JSON(http.StatusOK, view)
		return true
	case "/api/v1/admin/access-token-audit-logs":
		s.listAccessTokenAuditLogs(c)
		return true
	}
	return false
}

func (s *Server) listAccessTokens(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where, args := "1=1", []any{}
	if purpose := c.Query("purpose"); purpose != "" {
		where += " AND purpose = ?"
		args = append(args, purpose)
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM access_tokens WHERE "+where, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM access_tokens WHERE "+where+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.accessTokenView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) accessTokenView(id int64) (gin.H, error) {
	var name, purpose, mask, allowedCIDRs, created, updated, lastIP string
	var disabled, requests int64
	var expires, lastUsed sql.NullString
	err := s.store.QueryRow(`SELECT name, purpose, mask, allowed_cidrs, disabled, expires_at, request_count, last_used_at,
		last_used_ip, created_at, updated_at FROM access_tokens WHERE id = ?`, id).
		Scan(&name, &purpose, &mask, &allowedCIDRs, &disabled, &expires, &requests, &lastUsed, &lastIP, &created, &updated)
	if err != nil {
		return nil, err
	}
	return gin.H{"id": id, "name": name, "purpose": purpose, "mask": mask, "allowedCidrs": splitNonEmpty(allowedCIDRs),
		"neverExpires": !expires.Valid, "disabled": disabled != 0, "expiresAt": nullableString(expires),
		"requestCount": strconv.FormatInt(requests, 10),
		"lastUsedAt":   nullableString(lastUsed), "lastUsedIp": lastIP, "createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) createAccessToken(c *gin.Context, identity *Identity) {
	var payload struct {
		Name          string   `json:"name"`
		Purpose       string   `json:"purpose"`
		AllowedCIDRs  []string `json:"allowedCidrs"`
		ExpiresAt     *string  `json:"expiresAt"`
		ExpiresInDays *int     `json:"expiresInDays"`
		NeverExpires  bool     `json:"neverExpires"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Name == "" {
		payload.Name = "Management API Token"
	}
	if payload.Purpose == "" {
		payload.Purpose = "management_api"
	}
	if payload.Purpose != "management_api" && payload.Purpose != "mcp" {
		fail(c, http.StatusBadRequest, "invalid_purpose", "purpose must be management_api or mcp")
		return
	}
	raw, err := auth.RandomToken(32)
	if err != nil {
		fail(c, http.StatusInternalServerError, "internal_error", "could not create token")
		return
	}
	plain := "agw_at_" + raw
	now := time.Now().UTC().Format(time.RFC3339Nano)
	expiresAt := any(nil)
	if !payload.NeverExpires {
		if payload.ExpiresAt != nil && *payload.ExpiresAt != "" {
			expiresAt = *payload.ExpiresAt
		} else {
			days := 90
			if payload.ExpiresInDays != nil {
				days = *payload.ExpiresInDays
			}
			if days < 1 || days > 365 {
				fail(c, http.StatusBadRequest, "invalid_expiry", "expiresInDays must be between 1 and 365")
				return
			}
			expiresAt = time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339Nano)
		}
	}
	result, err := s.store.Exec(`INSERT INTO access_tokens
		(owner_user_id, purpose, name, token_hash, mask, allowed_cidrs, disabled, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`, identity.User.ID, payload.Purpose, payload.Name,
		persistence.HashToken(plain), maskSecret(plain), strings.Join(payload.AllowedCIDRs, ","), expiresAt, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "access_token_create_failed", "could not create access token")
		return
	}
	id, _ := result.LastInsertId()
	view, _ := s.accessTokenView(id)
	c.JSON(http.StatusCreated, gin.H{"item": view, "secret": plain})
}

func (s *Server) accessTokenItem(c *gin.Context, id int64) {
	switch c.Request.Method {
	case http.MethodPatch:
		var payload struct {
			Name          *string   `json:"name"`
			AllowedCIDRs  *[]string `json:"allowedCidrs"`
			ExpiresAt     *string   `json:"expiresAt"`
			ExpiresInDays *int      `json:"expiresInDays"`
			NeverExpires  *bool     `json:"neverExpires"`
		}
		if !bindJSON(c, &payload) {
			return
		}
		view, err := s.accessTokenView(id)
		if err != nil {
			fail(c, http.StatusNotFound, "access_token_not_found", "access token not found")
			return
		}
		name := view["name"].(string)
		if payload.Name != nil {
			name = *payload.Name
		}
		if payload.AllowedCIDRs != nil {
			_, _ = s.store.Exec("UPDATE access_tokens SET allowed_cidrs = ? WHERE id = ?", strings.Join(*payload.AllowedCIDRs, ","), id)
		}
		if payload.ExpiresAt != nil {
			_, _ = s.store.Exec("UPDATE access_tokens SET expires_at = ? WHERE id = ?", nullableStringValue(payload.ExpiresAt), id)
		}
		if payload.NeverExpires != nil {
			if *payload.NeverExpires {
				_, _ = s.store.Exec("UPDATE access_tokens SET expires_at = NULL WHERE id = ?", id)
			} else {
				days := 90
				if payload.ExpiresInDays != nil {
					days = *payload.ExpiresInDays
				}
				if days < 1 || days > 365 {
					fail(c, http.StatusBadRequest, "invalid_expiry", "expiresInDays must be between 1 and 365")
					return
				}
				_, _ = s.store.Exec("UPDATE access_tokens SET expires_at = ? WHERE id = ?",
					time.Now().UTC().Add(time.Duration(days)*24*time.Hour).Format(time.RFC3339Nano), id)
			}
		}
		_, _ = s.store.Exec("UPDATE access_tokens SET name = ?, updated_at = ? WHERE id = ?", name, time.Now().UTC().Format(time.RFC3339Nano), id)
	case http.MethodDelete:
		_, _ = s.store.Exec("DELETE FROM access_tokens WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	view, err := s.accessTokenView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "access_token_not_found", "access token not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func splitNonEmpty(value string) []string {
	items := make([]string, 0)
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func nullableStringValue(value *string) any {
	if value == nil || *value == "" {
		return nil
	}
	return *value
}
