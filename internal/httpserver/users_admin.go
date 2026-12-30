package httpserver

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

func (s *Server) handleUserAdmin(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/admin/users":
		switch c.Request.Method {
		case http.MethodGet:
			s.listUsers(c)
		case http.MethodPost:
			s.createUser(c)
		default:
			return false
		}
		return true
	case "/api/v1/admin/users/:id":
		switch c.Request.Method {
		case http.MethodGet:
			s.getUser(c)
		case http.MethodPut:
			s.updateUser(c)
		case http.MethodDelete:
			s.deleteUser(c)
		default:
			return false
		}
		return true
	case "/api/v1/admin/users/:id/enable", "/api/v1/admin/users/:id/disable",
		"/api/v1/admin/users/:id/unlock",
		"/api/v1/admin/users/:id/reset-mfa",
		"/api/v1/admin/users/:id/reset-password",
		"/api/v1/admin/users/:id/reset-token-quota",
		"/api/v1/admin/users/:id/reset-token-usage",
		"/api/v1/admin/users/bulk", "/api/v1/admin/users/bulk/group":
		s.handleUserAction(c, identity)
		return true
	case "/api/v1/admin/users/:id/api-keys":
		s.handleModelKeyCollection(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/users/:id/api-keys/:keyId",
		"/api/v1/admin/users/:id/api-keys/:keyId/enable",
		"/api/v1/admin/users/:id/api-keys/:keyId/disable",
		"/api/v1/admin/users/:id/api-keys/:keyId/rotate":
		s.handleModelKeyItem(c, PathID(c, "id"), PathID(c, "keyId"))
		return true
	case "/api/v1/admin/users/:id/token-quota":
		s.handleUserTokenQuota(c, PathID(c, "id"))
		return true
	}
	return false
}

func (s *Server) listUsers(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	keyword := strings.TrimSpace(c.Query("keyword"))
	where := "1=1"
	args := []any{}
	if keyword != "" {
		where += " AND (username LIKE ? OR note LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	switch c.Query("status") {
	case "enabled":
		where += " AND disabled = 0"
	case "disabled":
		where += " AND disabled = 1"
	case "locked":
		where += " AND locked_until IS NOT NULL"
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM users WHERE "+where, args...).Scan(&total)
	rows, err := s.store.Query("SELECT id FROM users WHERE "+where+" ORDER BY id ASC LIMIT ? OFFSET ?", append(args, pageSize, offset)...)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not list users")
		return
	}
	defer rows.Close()
	items := make([]any, 0)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			if view, err := s.userView(id); err == nil {
				items = append(items, view)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total, "usedUsers": total})
}

func (s *Server) getUser(c *gin.Context) {
	view, err := s.userView(PathID(c, "id"))
	if err != nil {
		fail(c, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) userView(id int64) (gin.H, error) {
	user, err := auth.FindUserByID(s.store, id)
	if err != nil {
		return nil, err
	}
	group := gin.H{"id": user.UserGroupID, "name": "", "enabled": true, "isDefault": false}
	var groupName string
	var groupEnabled, groupDefault int
	if s.store.QueryRow("SELECT name, enabled, is_default FROM user_groups WHERE id = ?", user.UserGroupID).
		Scan(&groupName, &groupEnabled, &groupDefault) == nil {
		group = gin.H{"id": user.UserGroupID, "name": groupName, "enabled": groupEnabled != 0, "isDefault": groupDefault != 0}
	}
	var mfaCount int
	_ = s.store.QueryRow("SELECT COUNT(*) FROM user_mfa_totp WHERE user_id = ?", id).Scan(&mfaCount)
	identitySources := make([]string, 0)
	sourceRows, _ := s.store.Query(`SELECT DISTINCT s.provider FROM external_identities i
		JOIN enterprise_auth_sources s ON s.id = i.source_id WHERE i.user_id = ?`, id)
	if sourceRows != nil {
		for sourceRows.Next() {
			var provider string
			if sourceRows.Scan(&provider) == nil {
				identitySources = append(identitySources, provider)
			}
		}
		_ = sourceRows.Close()
	}
	return gin.H{
		"tokenQuotaSummary":  s.gateway.TokenQuotaForUser(id),
		"id":                 user.ID,
		"username":           user.Username,
		"role":               user.Role,
		"userGroup":          group,
		"note":               user.Note,
		"enabled":            !user.Disabled,
		"expiresAt":          nullableString(user.ExpiresAt),
		"lockedUntil":        nullableString(user.LockedUntil),
		"mustChangePassword": user.MustChangePassword,
		"mfaEnabled":         mfaCount > 0,
		"identitySources":    identitySources,
		"lastLoginAt":        nullableString(user.LastLoginAt),
		"createdAt":          user.CreatedAt,
		"updatedAt":          user.UpdatedAt,
	}, nil
}

func (s *Server) createUser(c *gin.Context) {
	var payload struct {
		Username    string  `json:"username"`
		Password    string  `json:"password"`
		UserGroupID int64   `json:"userGroupId"`
		Note        string  `json:"note"`
		Role        string  `json:"role"`
		ExpiresAt   *string `json:"expiresAt"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if limits, ok := s.gatewaySettings()["limits"].(map[string]any); ok {
		if maximum := intValue(limits["maxUsers"]); maximum > 0 {
			var count int
			_ = s.store.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
			if count >= maximum {
				fail(c, http.StatusConflict, "user_limit_reached", "maximum user count has been reached")
				return
			}
		}
	}
	payload.Username = strings.TrimSpace(payload.Username)
	if len(payload.Username) < 3 {
		fail(c, http.StatusBadRequest, "invalid_username", "username must contain at least 3 characters")
		return
	}
	hash, err := auth.HashPassword(payload.Password)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}
	if payload.Role == "" {
		payload.Role = "user"
	}
	if payload.Role != "user" && payload.Role != "readonly_admin" {
		fail(c, http.StatusBadRequest, "invalid_role", "invalid user role")
		return
	}
	if payload.UserGroupID <= 0 {
		_ = s.store.QueryRow("SELECT id FROM user_groups WHERE is_default = 1 LIMIT 1").Scan(&payload.UserGroupID)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.store.Exec(`INSERT INTO users
		(username, password_hash, role, user_group_id, note, token_usage_baseline, must_change_password, disabled,
		 failed_login_count, created_at, updated_at, expires_at)
		VALUES (?, ?, ?, ?, ?, 0, 1, 0, 0, ?, ?, ?)`,
		payload.Username, hash, payload.Role, payload.UserGroupID, payload.Note, now, now, payload.ExpiresAt)
	if err != nil {
		fail(c, http.StatusConflict, "username_conflict", "username already exists")
		return
	}
	id, _ := result.LastInsertId()
	view, _ := s.userView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) updateUser(c *gin.Context) {
	id := PathID(c, "id")
	user, err := auth.FindUserByID(s.store, id)
	if err != nil {
		fail(c, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	var payload struct {
		Username       string  `json:"username"`
		Role           string  `json:"role"`
		UserGroupID    *int64  `json:"userGroupId"`
		Note           *string `json:"note"`
		Enabled        *bool   `json:"enabled"`
		ExpiresAt      *string `json:"expiresAt"`
		ClearExpiresAt bool    `json:"clearExpiresAt"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Username == "" {
		payload.Username = user.Username
	}
	if payload.Role == "" {
		payload.Role = user.Role
	}
	groupID := user.UserGroupID
	if payload.UserGroupID != nil {
		groupID = *payload.UserGroupID
	}
	note := user.Note
	if payload.Note != nil {
		note = *payload.Note
	}
	disabled := user.Disabled
	if payload.Enabled != nil {
		disabled = !*payload.Enabled
	}
	var expires any = nullableString(user.ExpiresAt)
	if payload.ClearExpiresAt {
		expires = nil
	} else if payload.ExpiresAt != nil {
		expires = *payload.ExpiresAt
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.store.Exec(`UPDATE users SET username = ?, role = ?, user_group_id = ?, note = ?, disabled = ?,
		expires_at = ?, updated_at = ? WHERE id = ?`,
		payload.Username, payload.Role, groupID, note, boolInt(disabled), expires, now, id); err != nil {
		fail(c, http.StatusConflict, "user_update_failed", "could not update user")
		return
	}
	if disabled {
		_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
	}
	view, _ := s.userView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) deleteUser(c *gin.Context) {
	id := PathID(c, "id")
	var role string
	if err := s.store.QueryRow("SELECT role FROM users WHERE id = ?", id).Scan(&role); err != nil {
		fail(c, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	if role == "admin" {
		fail(c, http.StatusConflict, "administrator_is_immutable", "administrator is immutable")
		return
	}
	_, _ = s.store.Exec("DELETE FROM api_keys WHERE user_id = ?", id)
	_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
	_, _ = s.store.Exec("DELETE FROM user_usage_totals WHERE user_id = ?", id)
	_, err := s.store.Exec("DELETE FROM users WHERE id = ?", id)
	if err != nil {
		fail(c, http.StatusInternalServerError, "user_delete_failed", "could not delete user")
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) handleUserAction(c *gin.Context, identity *Identity) {
	route := c.FullPath()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if route == "/api/v1/admin/users/bulk" || route == "/api/v1/admin/users/bulk/group" {
		var payload struct {
			IDs         []int64 `json:"ids"`
			UserIDs     []int64 `json:"userIds"`
			Enabled     *bool   `json:"enabled"`
			UserGroupID int64   `json:"userGroupId"`
		}
		if !bindJSON(c, &payload) {
			return
		}
		ids := payload.IDs
		if len(ids) == 0 {
			ids = payload.UserIDs
		}
		for _, id := range ids {
			if payload.UserGroupID > 0 {
				_, _ = s.store.Exec("UPDATE users SET user_group_id = ?, updated_at = ? WHERE id = ? AND role <> 'admin'", payload.UserGroupID, now, id)
			} else if payload.Enabled != nil {
				_, _ = s.store.Exec("UPDATE users SET disabled = ?, updated_at = ? WHERE id = ? AND role <> 'admin'", boolInt(!*payload.Enabled), now, id)
				if !*payload.Enabled {
					_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
				}
			} else if c.Request.Method == http.MethodDelete || c.Query("delete") == "true" {
				_, _ = s.store.Exec("DELETE FROM users WHERE id = ? AND role <> 'admin'", id)
				_, _ = s.store.Exec("DELETE FROM api_keys WHERE user_id = ?", id)
				_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
			}
		}
		c.JSON(http.StatusOK, gin.H{"updated": len(ids)})
		return
	}
	id := PathID(c, "id")
	switch {
	case strings.HasSuffix(route, "/enable"):
		_, _ = s.store.Exec("UPDATE users SET disabled = 0, updated_at = ? WHERE id = ?", now, id)
	case strings.HasSuffix(route, "/disable"):
		_, _ = s.store.Exec("UPDATE users SET disabled = 1, updated_at = ? WHERE id = ?", now, id)
		_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
	case strings.HasSuffix(route, "/unlock"):
		_, _ = s.store.Exec("UPDATE users SET failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?", now, id)
	case strings.HasSuffix(route, "/reset-mfa"):
		_, _ = s.store.Exec("DELETE FROM user_mfa_totp WHERE user_id = ?", id)
	case strings.HasSuffix(route, "/reset-password"):
		var payload struct {
			Password string `json:"password"`
		}
		_ = bindJSON(c, &payload)
		pass := payload.Password
		if pass == "" {
			pass, _ = auth.RandomToken(18)
		}
		hash, err := auth.HashPassword(pass)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_password", err.Error())
			return
		}
		_, _ = s.store.Exec("UPDATE users SET password_hash = ?, must_change_password = 1, updated_at = ? WHERE id = ?", hash, now, id)
		_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ?", id)
		view, viewErr := s.userView(id)
		if viewErr != nil {
			fail(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		c.JSON(http.StatusOK, view)
		return
	case strings.HasSuffix(route, "/reset-token-quota"):
		_, _ = s.store.Exec(`UPDATE users SET quota_started_at = ?, token_usage_baseline = COALESCE((SELECT total_tokens FROM user_usage_totals WHERE user_id = ?), 0), updated_at = ? WHERE id = ?`, now, id, now, id)
		c.JSON(http.StatusOK, s.gateway.TokenQuotaForUser(id))
		return
	case strings.HasSuffix(route, "/reset-token-usage"):
		_, _ = s.store.Exec("DELETE FROM user_usage_totals WHERE user_id = ?", id)
		_, _ = s.store.Exec("UPDATE users SET token_usage_baseline = 0, token_usage_reset_at = ?, updated_at = ? WHERE id = ?", now, now, id)
		c.JSON(http.StatusOK, s.gateway.TokenQuotaForUser(id))
		return
	}
	view, err := s.userView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) handleUserTokenQuota(c *gin.Context, id int64) {
	var count int
	if s.store.QueryRow("SELECT COUNT(*) FROM users WHERE id = ?", id).Scan(&count) != nil || count == 0 {
		fail(c, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	c.JSON(http.StatusOK, s.gateway.TokenQuotaForUser(id))
}

func (s *Server) handleModelKeyCollection(c *gin.Context, userID int64) {
	if c.Request.Method == http.MethodGet {
		page, pageSize, offset := pageParams(c)
		where := "user_id = ?"
		args := []any{userID}
		if c.Query("enabledOnly") == "true" {
			where += " AND disabled = 0"
		}
		var total int64
		_ = s.store.QueryRow("SELECT COUNT(*) FROM api_keys WHERE "+where, args...).Scan(&total)
		rows, err := s.store.Query("SELECT id FROM api_keys WHERE "+where+" ORDER BY id DESC LIMIT ? OFFSET ?",
			append(args, pageSize, offset)...)
		if err != nil {
			fail(c, http.StatusInternalServerError, "database_unavailable", "could not list API keys")
			return
		}
		defer rows.Close()
		items := make([]any, 0)
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if item, err := s.modelKeyView(id); err == nil {
					items = append(items, item)
				}
			}
		}
		revealEnabled, _ := s.gatewaySettings()["apiKeyRevealEnabled"].(bool)
		c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total, "revealEnabled": revealEnabled})
		return
	}
	var payload struct {
		Name string `json:"name"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" {
		payload.Name = "API Key"
	}
	item, secret, err := s.createModelKey(userID, payload.Name)
	if err != nil {
		fail(c, http.StatusConflict, "api_key_create_failed", "could not create API key")
		return
	}
	c.JSON(http.StatusCreated, gin.H{"item": item, "apiKey": secret})
}

func (s *Server) handleModelKeyItem(c *gin.Context, userID, keyID int64) {
	route := c.FullPath()
	switch {
	case c.Request.Method == http.MethodPatch:
		var payload struct {
			Name string `json:"name"`
		}
		if !bindJSON(c, &payload) {
			return
		}
		if strings.TrimSpace(payload.Name) == "" {
			fail(c, http.StatusBadRequest, "invalid_name", "name is required")
			return
		}
		_, _ = s.store.Exec("UPDATE api_keys SET name = ? WHERE id = ? AND user_id = ?", strings.TrimSpace(payload.Name), keyID, userID)
		c.Status(http.StatusNoContent)
		return
	case c.Request.Method == http.MethodDelete:
		_, _ = s.store.Exec("DELETE FROM api_keys WHERE id = ? AND user_id = ?", keyID, userID)
		c.Status(http.StatusNoContent)
		return
	case strings.HasSuffix(route, "/disable"):
		_, _ = s.store.Exec("UPDATE api_keys SET disabled = 1 WHERE id = ? AND user_id = ?", keyID, userID)
	case strings.HasSuffix(route, "/enable"):
		_, _ = s.store.Exec("UPDATE api_keys SET disabled = 0 WHERE id = ? AND user_id = ?", keyID, userID)
	case strings.HasSuffix(route, "/rotate"):
		secret, err := auth.RandomToken(32)
		if err != nil {
			fail(c, http.StatusInternalServerError, "internal_error", "could not rotate key")
			return
		}
		plain := "sk-" + secret
		envelope, _ := s.vault.EncryptString(plain)
		prefix := plain[:11]
		_, _ = s.store.Exec("UPDATE api_keys SET key_hash = ?, key_envelope = ?, prefix = ?, mask = ? WHERE id = ? AND user_id = ?",
			persistence.HashToken(plain), envelope, prefix, modelKeyMask(plain, prefix), keyID, userID)
		item, _ := s.modelKeyView(keyID)
		c.JSON(http.StatusOK, gin.H{"item": item, "apiKey": plain})
		return
	case strings.HasSuffix(route, "/reveal"):
		if enabled, _ := s.gatewaySettings()["apiKeyRevealEnabled"].(bool); !enabled {
			fail(c, http.StatusConflict, "api_key_reveal_unavailable", "API key reveal is disabled")
			return
		}
		var envelope string
		if err := s.store.QueryRow("SELECT key_envelope FROM api_keys WHERE id = ? AND user_id = ?", keyID, userID).Scan(&envelope); err != nil {
			fail(c, http.StatusNotFound, "api_key_not_found", "API key not found")
			return
		}
		plain, err := s.vault.DecryptString(envelope)
		if err != nil {
			fail(c, http.StatusInternalServerError, "api_key_reveal_unavailable", "API key could not be revealed")
			return
		}
		c.JSON(http.StatusOK, gin.H{"apiKey": plain})
		return
	default:
		return
	}
	item, err := s.modelKeyView(keyID)
	if err != nil {
		fail(c, http.StatusNotFound, "api_key_not_found", "API key not found")
		return
	}
	c.JSON(http.StatusOK, item)
}

func (s *Server) createModelKey(userID int64, name string) (gin.H, string, error) {
	if limits, ok := s.gatewaySettings()["limits"].(map[string]any); ok {
		if maximum := intValue(limits["maxApiKeysPerUser"]); maximum > 0 {
			var count int
			_ = s.store.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", userID).Scan(&count)
			if count >= maximum {
				return nil, "", errors.New("maximum API key count reached")
			}
		}
	}
	raw, err := auth.RandomToken(32)
	if err != nil {
		return nil, "", err
	}
	plain := "sk-" + raw
	envelope, err := s.vault.EncryptString(plain)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	prefix := plain[:11]
	result, err := s.store.Exec(`INSERT INTO api_keys
		(user_id, name, key_hash, key_envelope, prefix, mask, disabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?)`, userID, name, persistence.HashToken(plain), envelope, prefix, modelKeyMask(plain, prefix), now)
	if err != nil {
		return nil, "", err
	}
	id, _ := result.LastInsertId()
	item, err := s.modelKeyView(id)
	return item, plain, err
}

func (s *Server) modelKeyView(id int64) (gin.H, error) {
	var item gin.H = gin.H{}
	var name, prefix, mask string
	var disabled int
	var created string
	var lastUsed, envelope sql.NullString
	err := s.store.QueryRow("SELECT name, prefix, mask, disabled, created_at, last_used_at, key_envelope FROM api_keys WHERE id = ?", id).
		Scan(&name, &prefix, &mask, &disabled, &created, &lastUsed, &envelope)
	if err != nil {
		return nil, err
	}
	item = gin.H{
		"id": id, "name": name, "prefix": prefix, "mask": mask, "enabled": disabled == 0,
		"createdAt": created, "lastUsedAt": nullableString(lastUsed), "revealSupported": envelope.Valid && envelope.String != "",
	}
	if envelope.Valid && envelope.String != "" {
		if plain, err := s.vault.DecryptString(envelope.String); err == nil && len(plain) >= 4 {
			mask = modelKeyMask(plain, prefix)
			item["mask"] = mask
		}
	}
	return item, nil
}

func modelKeyMask(plain, prefix string) string {
	if len(plain) < 4 {
		return prefix + "..."
	}
	return prefix + "..." + plain[len(plain)-4:]
}

func maskSecret(value string) string {
	if len(value) <= 10 {
		return "****"
	}
	return value[:7] + "..." + value[len(value)-4:]
}

func nullableString(value sql.NullString) any {
	if value.Valid && value.String != "" {
		return value.String
	}
	return nil
}

func parseRawJSON(value string) any {
	var out any
	if json.Unmarshal([]byte(value), &out) != nil {
		return map[string]any{}
	}
	return out
}

func idFromResult(result sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	return id, err
}

func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}
