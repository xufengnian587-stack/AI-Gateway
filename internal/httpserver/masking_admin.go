package httpserver

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

type maskingRulePayload struct {
	Name         string `json:"name"`
	MatchType    string `json:"matchType"`
	Pattern      string `json:"pattern"`
	Replacement  string `json:"replacement"`
	Enabled      *bool  `json:"enabled"`
	ReplyRestore *bool  `json:"replyRestore"`
}

func (s *Server) maskingRulesList(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_masking_custom_rules").Scan(&total)
	rows, _ := s.store.Query(`SELECT id, name, match_type, replacement, enabled, reply_restore
		FROM content_masking_custom_rules ORDER BY id DESC LIMIT ? OFFSET ?`, pageSize, offset)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name, matchType, replacement string
			var enabled, replyRestore int
			if rows.Scan(&id, &name, &matchType, &replacement, &enabled, &replyRestore) == nil {
				items = append(items, gin.H{"id": id, "name": name, "matchType": normalizeMaskingMatchType(matchType),
					"replacement": replacement, "enabled": enabled != 0, "replyRestore": replyRestore != 0})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func normalizeMaskingMatchType(value string) string {
	switch strings.ToLower(value) {
	case "literal", "regexp":
		if strings.EqualFold(value, "literal") {
			return "text"
		}
		return "regex"
	default:
		return strings.ToLower(value)
	}
}

func validateMaskingPayload(payload maskingRulePayload) string {
	if strings.TrimSpace(payload.Name) == "" || len([]rune(payload.Name)) > 128 {
		return "name is required and must be at most 128 characters"
	}
	if payload.MatchType != "text" && payload.MatchType != "regex" {
		return "matchType must be text or regex"
	}
	if payload.Pattern == "" || len([]rune(payload.Pattern)) > 4096 {
		return "pattern must contain 1 to 4096 characters"
	}
	if payload.Replacement == "" || len([]rune(payload.Replacement)) > 128 {
		return "replacement must contain 1 to 128 characters"
	}
	if payload.MatchType == "regex" {
		if _, err := regexp.Compile(payload.Pattern); err != nil {
			return "pattern is not a valid regular expression"
		}
	}
	return ""
}

func (s *Server) maskingCreateRule(c *gin.Context) {
	var payload maskingRulePayload
	if !bindJSON(c, &payload) {
		return
	}
	payload.MatchType = normalizeMaskingMatchType(payload.MatchType)
	if message := validateMaskingPayload(payload); message != "" {
		fail(c, http.StatusBadRequest, "invalid_masking_rule", message)
		return
	}
	enabled, replyRestore := true, false
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.ReplyRestore != nil {
		replyRestore = *payload.ReplyRestore
	}
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO content_masking_custom_rules
		(name, match_type, pattern_ciphertext, replacement, enabled, reply_restore, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, payload.Name, payload.MatchType, "plain:"+payload.Pattern,
		payload.Replacement, boolInt(enabled), boolInt(replyRestore), now, now)
	if err != nil {
		fail(c, http.StatusConflict, "masking_rule_create_failed", "a masking rule with this name already exists")
		return
	}
	id, _ := result.LastInsertId()
	c.JSON(http.StatusCreated, gin.H{"id": id, "name": payload.Name, "matchType": payload.MatchType,
		"replacement": payload.Replacement, "enabled": enabled, "replyRestore": replyRestore})
}

func (s *Server) maskingRuleAction(c *gin.Context, id int64) {
	var name, matchType, pattern, replacement, created, updated string
	var enabled, replyRestore int
	if err := s.store.QueryRow(`SELECT name, match_type, pattern_ciphertext, replacement, enabled, reply_restore, created_at, updated_at
		FROM content_masking_custom_rules WHERE id = ?`, id).
		Scan(&name, &matchType, &pattern, &replacement, &enabled, &replyRestore, &created, &updated); err != nil {
		fail(c, http.StatusNotFound, "masking_rule_not_found", "masking rule not found")
		return
	}
	pattern = strings.TrimPrefix(pattern, "plain:")
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM content_masking_custom_rules WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodPatch {
		var payload struct {
			Enabled *bool `json:"enabled"`
		}
		if !bindJSON(c, &payload) {
			return
		}
		enabledValue := enabled != 0
		if payload.Enabled != nil {
			enabledValue = *payload.Enabled
		}
		_, _ = s.store.Exec("UPDATE content_masking_custom_rules SET enabled = ?, updated_at = ? WHERE id = ?", boolInt(enabledValue), nowRFC3339(), id)
		c.JSON(http.StatusOK, gin.H{"id": id, "name": name, "matchType": normalizeMaskingMatchType(matchType),
			"replacement": replacement, "enabled": enabledValue, "replyRestore": replyRestore != 0})
		return
	}
	if c.Request.Method == http.MethodGet {
		c.JSON(http.StatusOK, gin.H{"id": id, "name": name, "matchType": normalizeMaskingMatchType(matchType),
			"pattern": pattern, "replacement": replacement, "enabled": enabled != 0, "replyRestore": replyRestore != 0})
		return
	}
	var payload maskingRulePayload
	if !bindJSON(c, &payload) {
		return
	}
	payload.MatchType = normalizeMaskingMatchType(payload.MatchType)
	if message := validateMaskingPayload(payload); message != "" {
		fail(c, http.StatusBadRequest, "invalid_masking_rule", message)
		return
	}
	enabledValue, replyRestoreValue := enabled != 0, replyRestore != 0
	if payload.Enabled != nil {
		enabledValue = *payload.Enabled
	}
	if payload.ReplyRestore != nil {
		replyRestoreValue = *payload.ReplyRestore
	}
	_, err := s.store.Exec(`UPDATE content_masking_custom_rules SET name = ?, match_type = ?, pattern_ciphertext = ?,
		replacement = ?, enabled = ?, reply_restore = ?, updated_at = ? WHERE id = ?`,
		payload.Name, payload.MatchType, "plain:"+payload.Pattern, payload.Replacement,
		boolInt(enabledValue), boolInt(replyRestoreValue), nowRFC3339(), id)
	if err != nil {
		fail(c, http.StatusConflict, "masking_rule_update_failed", "could not update masking rule")
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "name": payload.Name, "matchType": payload.MatchType,
		"replacement": payload.Replacement, "enabled": enabledValue, "replyRestore": replyRestoreValue})
}

func (s *Server) maskingPreview(c *gin.Context) {
	var payload struct {
		Text string `json:"text"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	text, count, findings := s.gateway.PreviewMasking(payload.Text)
	c.JSON(http.StatusOK, gin.H{"text": text, "replacementCount": count, "findings": findings})
}

func (s *Server) maskingLogsList(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column string }{
		{"from", "occurred_at"}, {"to", "occurred_at"}, {"status", "status"},
		{"requestModel", "request_model"}, {"requestID", "request_id"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			operator := "="
			if item.query == "from" {
				operator = ">="
			} else if item.query == "to" {
				operator = "<="
			}
			where = append(where, item.column+" "+operator+" ?")
			args = append(args, value)
		}
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_masking_events WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT request_id FROM content_masking_events WHERE `+clause+
		` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var requestID string
			if rows.Scan(&requestID) == nil {
				if view, err := s.maskingEventView(requestID); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) maskingEventView(requestID string) (gin.H, error) {
	var occurred, model, protocol, status, findingsRaw, failure string
	var duration, replacements, restored int64
	var stream int
	if err := s.store.QueryRow(`SELECT occurred_at, request_model, client_protocol, stream, status, duration_ms,
		replacement_count, restored_count, findings_json, failure_code FROM content_masking_events WHERE request_id = ?`, requestID).
		Scan(&occurred, &model, &protocol, &stream, &status, &duration, &replacements, &restored, &findingsRaw, &failure); err != nil {
		return nil, err
	}
	status = strings.ToLower(status)
	if status == "succeeded" {
		status = "masked"
	}
	findings := normalizeMaskingFindings(findingsRaw, replacements, restored)
	view := gin.H{
		"requestID": requestID, "occurredAt": occurred, "requestModel": model, "clientProtocol": protocol,
		"stream": stream != 0, "status": status, "durationMs": duration, "replacementCount": replacements,
		"restoredCount": restored, "findings": findings,
	}
	if failure != "" {
		view["failureCode"] = failure
	}
	return view, nil
}

func normalizeMaskingFindings(raw string, replacements, restored int64) []gin.H {
	var findings []gateway.MaskingFinding
	_ = json.Unmarshal([]byte(raw), &findings)
	result := make([]gin.H, 0, len(findings))
	for _, finding := range findings {
		item := gin.H{"type": finding.Type, "count": finding.Count}
		if item["type"] == "" {
			item["type"] = "custom"
		}
		if finding.RuleID > 0 {
			item["ruleID"] = finding.RuleID
		}
		if finding.Count <= 0 {
			item["count"] = 1
		}
		if restored > 0 {
			item["restoredCount"] = restored
		}
		result = append(result, item)
	}
	if len(result) == 0 && replacements > 0 {
		result = append(result, gin.H{"type": "custom", "count": replacements})
	}
	return result
}

func (s *Server) maskingLogDetail(c *gin.Context, requestID string) {
	view, err := s.maskingEventView(requestID)
	if err != nil {
		fail(c, http.StatusNotFound, "masking_event_not_found", "masking event not found")
		return
	}
	if c.Query("includeRuleNames") == "true" {
		ruleNames := map[string]string{}
		if findings, ok := view["findings"].([]gin.H); ok {
			for _, finding := range findings {
				if ruleID := int64(intValue(finding["ruleID"])); ruleID > 0 {
					name := s.lookupName("content_masking_custom_rules", ruleID)
					if name != "" {
						ruleNames[strconv.FormatInt(ruleID, 10)] = name
					}
				}
			}
		}
		view["ruleNames"] = ruleNames
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) maskingStatistics(c *gin.Context) {
	where := []string{"1=1"}
	args := []any{}
	if from := strings.TrimSpace(c.Query("from")); from != "" {
		where = append(where, "occurred_at >= ?")
		args = append(args, from)
	}
	if to := strings.TrimSpace(c.Query("to")); to != "" {
		where = append(where, "occurred_at <= ?")
		args = append(args, to)
	}
	if model := strings.TrimSpace(c.Query("requestModel")); model != "" {
		where = append(where, "request_model = ?")
		args = append(args, model)
	}
	if requestID := strings.TrimSpace(c.Query("requestID")); requestID != "" {
		where = append(where, "request_id = ?")
		args = append(args, requestID)
	}
	clause := strings.Join(where, " AND ")
	var processed, masked, failed, replacement int64
	_ = s.store.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status IN ('masked','succeeded') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END),0), COALESCE(SUM(replacement_count),0)
		FROM content_masking_events WHERE `+clause, args...).Scan(&processed, &masked, &failed, &replacement)
	byType := map[string]int64{}
	trendMap := map[string]gin.H{}
	rows, _ := s.store.Query("SELECT occurred_at, findings_json, replacement_count FROM content_masking_events WHERE "+clause, args...)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var occurred, findingsRaw string
			var count int64
			if rows.Scan(&occurred, &findingsRaw, &count) != nil {
				continue
			}
			var findings []gateway.MaskingFinding
			_ = json.Unmarshal([]byte(findingsRaw), &findings)
			for _, finding := range findings {
				maskType := finding.Type
				if maskType == "" {
					maskType = "custom"
				}
				amount := int64(finding.Count)
				if amount <= 0 {
					amount = 1
				}
				byType[maskType] += amount
			}
			day := occurred
			if len(day) >= 10 {
				day = day[:10]
			}
			bucket, ok := trendMap[day]
			if !ok {
				bucket = gin.H{"bucketStart": day + "T00:00:00Z", "processed": 0, "masked": 0,
					"failed": 0, "canceled": 0, "replacementCount": 0}
				trendMap[day] = bucket
			}
			bucket["processed"] = int64(intValue(bucket["processed"])) + 1
			bucket["masked"] = int64(intValue(bucket["masked"])) + 1
			bucket["replacementCount"] = int64(intValue(bucket["replacementCount"])) + count
		}
	}
	types := make([]gin.H, 0, len(byType))
	for maskType, count := range byType {
		types = append(types, gin.H{"type": maskType, "count": count})
	}
	days := make([]string, 0, len(trendMap))
	for day := range trendMap {
		days = append(days, day)
	}
	sort.Strings(days)
	trend := make([]gin.H, 0, len(days))
	for _, day := range days {
		trend = append(trend, trendMap[day])
	}
	if len(trend) > 31 {
		trend = trend[len(trend)-31:]
	}
	c.JSON(http.StatusOK, gin.H{
		"processed": processed, "masked": masked, "failed": failed, "canceled": 0,
		"replacementCount": replacement, "byType": types, "trend": trend,
	})
}

func nullableIntValueFromSQL(value sql.NullInt64) any {
	if value.Valid {
		return value.Int64
	}
	return nil
}
