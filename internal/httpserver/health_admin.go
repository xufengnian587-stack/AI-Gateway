package httpserver

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

func (s *Server) listHealthAccounts(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	summary := gin.H{}
	var totalAccounts, enabledAccounts, unavailableAccounts, cooldownAccounts int64
	_ = s.store.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN enabled = 1 AND health_status = 'unavailable' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN enabled = 1 AND health_status = 'cooldown' THEN 1 ELSE 0 END),0)
		FROM upstream_accounts`).Scan(&totalAccounts, &enabledAccounts, &unavailableAccounts, &cooldownAccounts)
	var enabledKeys, unavailableKeys, cooldownKeys int64
	_ = s.store.QueryRow(`SELECT COALESCE(SUM(CASE WHEN k.enabled = 1 AND a.enabled = 1 THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN k.enabled = 1 AND a.enabled = 1 AND k.health_status = 'unavailable' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN k.enabled = 1 AND a.enabled = 1 AND k.health_status = 'cooldown' THEN 1 ELSE 0 END),0)
		FROM upstream_account_keys k JOIN upstream_accounts a ON a.id = k.account_id`).
		Scan(&enabledKeys, &unavailableKeys, &cooldownKeys)
	var enabledModels, unavailableModels, cooldownModels int64
	_ = s.store.QueryRow(`SELECT COALESCE(SUM(CASE WHEN m.enabled = 1 AND a.enabled = 1 THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN m.enabled = 1 AND a.enabled = 1 AND m.health_status = 'unavailable' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN m.enabled = 1 AND a.enabled = 1 AND m.health_status = 'cooldown' THEN 1 ELSE 0 END),0)
		FROM upstream_account_models m JOIN upstream_accounts a ON a.id = m.account_id`).
		Scan(&enabledModels, &unavailableModels, &cooldownModels)
	summary = gin.H{
		"totalAccounts": totalAccounts, "enabledAccounts": enabledAccounts,
		"unavailableAccounts": unavailableAccounts, "cooldownAccounts": cooldownAccounts,
		"enabledKeys": enabledKeys, "unavailableKeys": unavailableKeys, "cooldownKeys": cooldownKeys,
		"enabledModels": enabledModels, "unavailableModels": unavailableModels, "cooldownModels": cooldownModels,
	}
	where := []string{"1=1"}
	args := []any{}
	if provider := strings.TrimSpace(c.Query("provider")); provider != "" {
		where = append(where, "provider = ?")
		args = append(args, provider)
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "(name LIKE ? OR provider LIKE ?)")
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	if status := strings.TrimSpace(c.Query("healthStatus")); status != "" {
		statuses := strings.Split(status, ",")
		placeholders := make([]string, len(statuses))
		for index, value := range statuses {
			placeholders[index] = "?"
			args = append(args, strings.TrimSpace(value))
		}
		where = append(where, "health_status IN ("+strings.Join(placeholders, ",")+")")
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM upstream_accounts WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM upstream_accounts WHERE "+clause+" ORDER BY priority, id LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.healthAccountView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"summary": summary, "items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) healthAccountView(id int64) (gin.H, error) {
	var name, provider, accountType, status, reason, detail, healthJSON string
	var enabled, healthEnabled, healthInterval, healthModel int
	var cooldown, checked, verified sql.NullString
	if err := s.store.QueryRow(`SELECT name, provider, account_type, enabled, health_status, health_reason, health_detail,
		cooldown_until, health_checked_at, last_verified_at, health_check_enabled, health_check_interval_minutes, health_check_model_id
		FROM upstream_accounts WHERE id = ?`, id).
		Scan(&name, &provider, &accountType, &enabled, &status, &reason, &detail, &cooldown, &checked, &verified,
			&healthEnabled, &healthInterval, &healthModel); err != nil {
		return nil, err
	}
	keys := make([]any, 0)
	keyRows, _ := s.store.Query("SELECT id FROM upstream_account_keys WHERE account_id = ? ORDER BY id", id)
	if keyRows != nil {
		for keyRows.Next() {
			var keyID int64
			if keyRows.Scan(&keyID) == nil {
				if view, err := s.upstreamKeyView(id, keyID); err == nil {
					keys = append(keys, view)
				}
			}
		}
		_ = keyRows.Close()
	}
	models := make([]any, 0)
	modelRows, _ := s.store.Query("SELECT id FROM upstream_account_models WHERE account_id = ? ORDER BY sort, id", id)
	if modelRows != nil {
		for modelRows.Next() {
			var modelID int64
			if modelRows.Scan(&modelID) == nil {
				if view, err := s.accountModelView(id, modelID); err == nil {
					models = append(models, view)
				}
			}
		}
		_ = modelRows.Close()
	}
	_ = healthJSON
	return gin.H{
		"id": id, "name": name, "provider": provider, "accountType": accountType, "enabled": enabled != 0,
		"healthStatus": status, "healthReason": reason, "healthDetail": detail,
		"cooldownUntil": nullableString(cooldown), "healthCheckedAt": nullableString(checked),
		"lastVerifiedAt": nullableString(verified),
		"healthCheck":    gin.H{"enabled": healthEnabled != 0, "intervalMinutes": healthInterval, "modelId": healthModel},
		"keys":           keys, "models": models,
	}, nil
}

func (s *Server) listHealthEvents(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column, operator string }{
		{"accountId", "e.account_id", "="}, {"targetType", "e.target_type", "="},
		{"source", "e.source", "="}, {"reasonCode", "e.reason_code", "="},
		{"newStatus", "e.new_status", "="}, {"from", "e.occurred_at", ">="},
		{"to", "e.occurred_at", "<="},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" "+item.operator+" ?")
			args = append(args, value)
		}
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM upstream_health_events e WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT e.id, e.occurred_at, e.account_id, COALESCE(a.name, ''), COALESCE(a.provider, ''),
		e.target_type, e.target_id, e.target_name, e.source, e.previous_status, e.new_status, e.reason_code,
		e.upstream_status, e.detail, e.request_id, e.cooldown_until,
		(SELECT display_name FROM deleted_resource_labels d WHERE d.resource_id = e.account_id LIMIT 1)
		FROM upstream_health_events e LEFT JOIN upstream_accounts a ON a.id = e.account_id
		WHERE `+clause+` ORDER BY e.id DESC LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, accountID, targetID int64
			var occurred, accountName, provider, targetType, targetName, source, previous, newStatus, reason, detail, requestID string
			var upstreamStatus sql.NullInt64
			var cooldown, deletedName sql.NullString
			if rows.Scan(&id, &occurred, &accountID, &accountName, &provider, &targetType, &targetID, &targetName,
				&source, &previous, &newStatus, &reason, &upstreamStatus, &detail, &requestID, &cooldown, &deletedName) == nil {
				accountDeleted := accountName == ""
				if accountDeleted && deletedName.Valid {
					accountName = deletedName.String
				}
				var upstreamStatusValue any
				if upstreamStatus.Valid {
					upstreamStatusValue = upstreamStatus.Int64
				}
				items = append(items, gin.H{
					"id": id, "occurredAt": occurred, "accountId": accountID, "accountName": accountName,
					"accountDeleted": accountDeleted, "provider": provider, "targetType": targetType,
					"targetId": targetID, "targetName": targetName, "source": source,
					"previousStatus": previous, "newStatus": newStatus, "reasonCode": reason,
					"upstreamStatus": upstreamStatusValue, "detail": detail, "requestId": requestID,
					"cooldownUntil": nullableString(cooldown),
				})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) updateHealthConfig(c *gin.Context, id int64) {
	var payload struct {
		HealthCheck *struct {
			Enabled         *bool `json:"enabled"`
			IntervalMinutes *int  `json:"intervalMinutes"`
			ModelID         *int  `json:"modelId"`
		} `json:"healthCheck"`
		Enabled         *bool `json:"enabled"`
		IntervalMinutes *int  `json:"intervalMinutes"`
		ModelID         *int  `json:"modelId"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	var enabled, interval, modelID int
	if err := s.store.QueryRow("SELECT health_check_enabled, health_check_interval_minutes, health_check_model_id FROM upstream_accounts WHERE id = ?", id).
		Scan(&enabled, &interval, &modelID); err != nil {
		fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
		return
	}
	apply := func(flag *bool, minutes, model *int) {
		if flag != nil {
			enabled = boolInt(*flag)
		}
		if minutes != nil {
			interval = *minutes
		}
		if model != nil {
			modelID = *model
		}
	}
	if payload.HealthCheck != nil {
		apply(payload.HealthCheck.Enabled, payload.HealthCheck.IntervalMinutes, payload.HealthCheck.ModelID)
	}
	apply(payload.Enabled, payload.IntervalMinutes, payload.ModelID)
	if enabled != 0 && (interval < 1 || interval > 1440) {
		fail(c, http.StatusBadRequest, "invalid_interval", "intervalMinutes must be between 1 and 1440")
		return
	}
	if interval < 0 || interval > 1440 {
		fail(c, http.StatusBadRequest, "invalid_interval", "intervalMinutes must be between 0 and 1440")
		return
	}
	if modelID > 0 {
		var count int
		_ = s.store.QueryRow("SELECT COUNT(*) FROM upstream_account_models WHERE id = ? AND account_id = ?", modelID, id).Scan(&count)
		if count == 0 {
			fail(c, http.StatusBadRequest, "invalid_health_model", "health check model does not belong to this account")
			return
		}
	}
	_, _ = s.store.Exec(`UPDATE upstream_accounts SET health_check_enabled = ?, health_check_interval_minutes = ?,
		health_check_model_id = ?, updated_at = ? WHERE id = ?`, enabled, interval, modelID, nowRFC3339(), id)
	view, _ := s.healthAccountView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) probeHealthAccount(c *gin.Context, id int64) {
	started := time.Now()
	var previousStatus string
	var healthModelID int64
	if err := s.store.QueryRow("SELECT health_status, health_check_model_id FROM upstream_accounts WHERE id = ?", id).
		Scan(&previousStatus, &healthModelID); err != nil {
		fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
		return
	}
	var modelID int64
	var protocol string
	if healthModelID > 0 {
		_ = s.store.QueryRow(`SELECT m.id, COALESCE(r.protocol_type, 'text') FROM upstream_account_models m
			LEFT JOIN request_model_definitions r ON r.id = m.model_definition_id
			WHERE m.id = ? AND m.account_id = ?`, healthModelID, id).
			Scan(&modelID, &protocol)
	}
	if modelID == 0 {
		_ = s.store.QueryRow(`SELECT m.id, COALESCE(r.protocol_type, 'text') FROM upstream_account_models m
			LEFT JOIN request_model_definitions r ON r.id = m.model_definition_id
			WHERE m.account_id = ? AND m.enabled = 1 ORDER BY m.sort, m.id LIMIT 1`, id).Scan(&modelID, &protocol)
	}
	keys := []int64{0}
	keyRows, _ := s.store.Query("SELECT id FROM upstream_account_keys WHERE account_id = ? AND enabled = 1 ORDER BY id", id)
	if keyRows != nil {
		enabledKeys := make([]int64, 0)
		for keyRows.Next() {
			var keyID int64
			if keyRows.Scan(&keyID) == nil {
				enabledKeys = append(enabledKeys, keyID)
			}
		}
		_ = keyRows.Close()
		if len(enabledKeys) > 0 {
			keys = enabledKeys
		}
	}
	results := make([]gin.H, 0, len(keys))
	currentStatus, currentReason, currentDetail := "available", "recovered", ""
	successes := 0
	for _, keyID := range keys {
		status, reason, detail, upstreamStatus := "available", "recovered", "", 0
		if modelID == 0 {
			status, reason, detail = "unavailable", "model_unavailable", "no enabled model is available for probing"
		} else {
			ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
			response, err := s.gateway.TestUpstream(ctx, gateway.UpstreamTestRequest{
				AccountID: id, ModelID: modelID, KeyID: keyID, Protocol: protocol,
				Payload: healthProbePayload(protocol),
			})
			cancel()
			if response != nil {
				upstreamStatus = response.StatusCode
			}
			if err != nil {
				status, reason, detail = "unavailable", classifyHealthReason(upstreamStatus), truncateHealthDetail(err.Error())
			}
		}
		if status == "available" {
			successes++
		} else if currentStatus == "available" {
			currentStatus, currentReason, currentDetail = status, reason, detail
		}
		targetName := "account credential"
		if keyID > 0 {
			var mask string
			_ = s.store.QueryRow("SELECT credential_mask FROM upstream_account_keys WHERE id = ?", keyID).Scan(&mask)
			targetName = mask
			_, _ = s.store.Exec(`UPDATE upstream_account_keys SET health_status = ?, health_reason = ?, health_detail = ?,
				health_checked_at = ?, last_verified_at = CASE WHEN ? = 'available' THEN ? ELSE last_verified_at END,
				cooldown_until = NULL, updated_at = ? WHERE id = ?`,
				status, reason, detail, nowRFC3339(), status, nowRFC3339(), nowRFC3339(), keyID)
			s.recordHealthEvent(id, "key", keyID, targetName, "probe", status, reason, upstreamStatus, detail, "", nil)
		}
		results = append(results, gin.H{"targetType": "key", "targetId": keyID, "targetName": targetName,
			"healthStatus": status, "healthReason": reason, "healthDetail": detail})
	}
	if modelID > 0 {
		modelStatus, modelReason, modelDetail := currentStatus, currentReason, currentDetail
		if successes > 0 {
			modelStatus, modelReason, modelDetail = "available", "recovered", ""
		}
		_, _ = s.store.Exec(`UPDATE upstream_account_models SET health_status = ?, health_reason = ?, health_detail = ?,
			health_checked_at = ?, cooldown_until = NULL, updated_at = ? WHERE id = ? AND account_id = ?`,
			modelStatus, modelReason, modelDetail, nowRFC3339(), nowRFC3339(), modelID, id)
	}
	_, _ = s.store.Exec(`UPDATE upstream_accounts SET health_status = ?, health_reason = ?, health_detail = ?,
		health_checked_at = ?, last_verified_at = CASE WHEN ? = 'available' THEN ? ELSE last_verified_at END,
		cooldown_until = NULL, updated_at = ? WHERE id = ?`,
		currentStatus, currentReason, currentDetail, nowRFC3339(), currentStatus, nowRFC3339(), nowRFC3339(), id)
	s.recordHealthEvent(id, "account", id, s.lookupName("upstream_accounts", id), "probe", currentStatus,
		currentReason, 0, currentDetail, "", nil)
	_ = previousStatus
	c.JSON(http.StatusOK, gin.H{"accountId": id, "durationMs": time.Since(started).Milliseconds(),
		"healthStatus": currentStatus, "healthReason": currentReason, "healthDetail": currentDetail, "results": results})
}

func healthProbePayload(protocol string) map[string]any {
	switch strings.ToLower(protocol) {
	case "anthropic_messages", "anthropicmessages", "anthropic":
		return map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Reply with OK."}}, "max_tokens": 8}
	case "openai_responses", "openairesponses":
		return map[string]any{"input": "Reply with OK.", "max_output_tokens": 8}
	case "openai_embeddings", "openaiembeddings", "embedding":
		return map[string]any{"input": "health check"}
	case "rerank":
		return map[string]any{"query": "health check", "documents": []string{"health check"}}
	case "openai_speech", "openaispeech", "speech":
		return map[string]any{"input": "health check", "voice": "alloy", "response_format": "mp3"}
	default:
		return map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Reply with OK."}}, "max_tokens": 8}
	}
}

func classifyHealthReason(status int) string {
	switch {
	case status == 401 || status == 403:
		return "auth_failed"
	case status == 429:
		return "rate_limited"
	case status == 402:
		return "quota_exhausted"
	case status == 404:
		return "model_unavailable"
	case status >= 500:
		return "upstream_error"
	case status == 0:
		return "upstream_unreachable"
	default:
		return "upstream_error"
	}
}

func truncateHealthDetail(value string) string {
	if len(value) > 512 {
		return value[:512]
	}
	return value
}

func (s *Server) recordHealthEvent(accountID int64, targetType string, targetID int64, targetName, source,
	newStatus, reason string, upstreamStatus int, detail, requestID string, cooldown any) {
	var previous string
	_ = s.store.QueryRow(`SELECT COALESCE((SELECT previous_status FROM upstream_health_events WHERE account_id = ? AND target_type = ? AND target_id = ? ORDER BY id DESC LIMIT 1), '')`,
		accountID, targetType, targetID).Scan(&previous)
	_ = source
	var upstream any
	if upstreamStatus > 0 {
		upstream = upstreamStatus
	}
	_, _ = s.store.Exec(`INSERT INTO upstream_health_events
		(occurred_at, account_id, target_type, target_id, target_name, source, previous_status, new_status,
		 reason_code, upstream_status, detail, request_id, cooldown_until, created_at)
		VALUES (?, ?, ?, ?, ?, 'probe', ?, ?, ?, ?, ?, ?, ?, ?)`,
		nowRFC3339(), accountID, targetType, targetID, targetName, previous, newStatus, reason, upstream,
		truncateHealthDetail(detail), requestID, cooldown, nowRFC3339())
}
