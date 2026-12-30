package httpserver

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) handleContentAdmin(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/admin/content-compliance/policies":
		if c.Request.Method == http.MethodPost {
			s.createPolicyGroup(c)
		} else {
			s.listPolicyGroups(c)
		}
		return true
	case "/api/v1/admin/content-compliance/policies/:id":
		s.policyGroupItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/content-compliance/words":
		if c.Request.Method == http.MethodPost {
			s.createSensitiveWord(c)
		} else {
			s.listSensitiveWords(c)
		}
		return true
	case "/api/v1/admin/content-compliance/words/:id":
		s.sensitiveWordItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/content-compliance/words/bulk":
		s.bulkDelete(c, "content_sensitive_words")
		return true
	case "/api/v1/admin/content-compliance/words/import-preview", "/api/v1/admin/content-compliance/words/import-preview-url",
		"/api/v1/admin/content-compliance/words/import":
		s.wordImport(c)
		return true
	case "/api/v1/admin/content-compliance/samples":
		if c.Request.Method == http.MethodPost {
			s.createSemanticSample(c)
		} else {
			s.listSemanticSamples(c)
		}
		return true
	case "/api/v1/admin/content-compliance/samples/:id":
		s.semanticSampleItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/content-compliance/samples/bulk":
		s.bulkDelete(c, "content_semantic_samples")
		return true
	case "/api/v1/admin/content-compliance/samples/import-preview", "/api/v1/admin/content-compliance/samples/import-preview-url",
		"/api/v1/admin/content-compliance/samples/import":
		s.contentImport(c, true)
		return true
	case "/api/v1/admin/content-compliance/statistics":
		s.complianceStatistics(c)
		return true
	case "/api/v1/admin/content-compliance/audits":
		s.listContentAudits(c)
		return true
	case "/api/v1/admin/content-compliance/audits/:id":
		s.contentAuditDetail(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/content-compliance/vector-tasks", "/api/v1/admin/content-compliance/vector-tasks/pending":
		s.vectorTasks(c, "content_compliance")
		return true
	case "/api/v1/admin/content-compliance/vector-tasks/current":
		s.currentVectorTask(c, "content_compliance")
		return true
	case "/api/v1/admin/content-compliance/vector-tasks/:id", "/api/v1/admin/content-compliance/vector-tasks/:id/cancel":
		s.vectorTaskItem(c, c.Param("id"), "content_compliance")
		return true
	case "/api/v1/admin/content-compliance/model-moderation/test":
		s.testModelModeration(c)
		return true
	case "/api/v1/admin/content-masking/rules":
		if c.Request.Method == http.MethodPost {
			s.maskingCreateRule(c)
		} else {
			s.maskingRulesList(c)
		}
		return true
	case "/api/v1/admin/content-masking/rules/:id":
		s.maskingRuleAction(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/content-masking/logs":
		s.maskingLogsList(c)
		return true
	case "/api/v1/admin/content-masking/logs/:requestID":
		s.maskingLogDetail(c, c.Param("requestID"))
		return true
	case "/api/v1/admin/content-masking/statistics":
		s.maskingStatistics(c)
		return true
	case "/api/v1/admin/content-masking/preview":
		s.maskingPreview(c)
		return true
	}
	return false
}

func (s *Server) listPolicyGroups(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column string }{
		{"action", "g.action"}, {"risk", "g.risk"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" = ?")
			args = append(args, value)
		}
	}
	if enabled := strings.TrimSpace(c.Query("enabled")); enabled == "true" {
		where = append(where, "g.enabled = 1")
	} else if enabled == "false" {
		where = append(where, "g.enabled = 0")
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "(g.name LIKE ? OR g.description LIKE ?)")
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_policy_groups g WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT g.id, g.name, g.action, g.risk, g.enabled, g.description,
		(SELECT COUNT(*) FROM content_sensitive_words w WHERE w.policy_group_id = g.id),
		(SELECT COUNT(*) FROM content_semantic_samples s WHERE s.policy_group_id = g.id),
		g.created_at, g.updated_at FROM content_policy_groups g WHERE `+clause+` ORDER BY g.id DESC LIMIT ? OFFSET ?`,
		append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name, action, risk, description, created, updated string
			var enabled int
			var wordCount, sampleCount int64
			if rows.Scan(&id, &name, &action, &risk, &enabled, &description, &wordCount, &sampleCount, &created, &updated) == nil {
				items = append(items, gin.H{"id": id, "name": name, "action": action, "risk": risk, "enabled": enabled != 0,
					"description": description, "wordCount": wordCount, "sampleCount": sampleCount,
					"createdAt": created, "updatedAt": updated})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) policyGroupView(id int64) (gin.H, error) {
	var name, action, risk, description, created, updated string
	var enabled int
	var wordCount, sampleCount int64
	err := s.store.QueryRow(`SELECT g.name, g.action, g.risk, g.enabled, g.description, g.created_at, g.updated_at,
		(SELECT COUNT(*) FROM content_sensitive_words w WHERE w.policy_group_id = g.id),
		(SELECT COUNT(*) FROM content_semantic_samples s WHERE s.policy_group_id = g.id)
		FROM content_policy_groups g WHERE g.id = ?`, id).
		Scan(&name, &action, &risk, &enabled, &description, &created, &updated, &wordCount, &sampleCount)
	if err != nil {
		return nil, err
	}
	return gin.H{"id": id, "name": name, "action": action, "risk": risk, "enabled": enabled != 0,
		"description": description, "wordCount": wordCount, "sampleCount": sampleCount,
		"createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) policyGroupItem(c *gin.Context, id int64) {
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM content_policy_groups WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodGet {
		view, err := s.policyGroupView(id)
		if err != nil {
			fail(c, http.StatusNotFound, "policy_group_not_found", "policy group not found")
			return
		}
		c.JSON(http.StatusOK, view)
		return
	}
	var payload struct {
		Name        string `json:"name"`
		Action      string `json:"action"`
		Risk        string `json:"risk"`
		Enabled     *bool  `json:"enabled"`
		Description string `json:"description"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.Action == "" {
		payload.Action = "block"
	}
	if payload.Risk == "" {
		payload.Risk = "medium"
	}
	if payload.Action != "block" && payload.Action != "audit_only" {
		fail(c, http.StatusBadRequest, "invalid_action", "action must be block or audit_only")
		return
	}
	if payload.Risk != "low" && payload.Risk != "medium" && payload.Risk != "high" {
		fail(c, http.StatusBadRequest, "invalid_risk", "risk must be low, medium or high")
		return
	}
	if len([]rune(payload.Description)) > 512 {
		fail(c, http.StatusBadRequest, "invalid_description", "description is too long")
		return
	}
	_, _ = s.store.Exec("UPDATE content_policy_groups SET name = ?, action = ?, risk = ?, enabled = ?, description = ?, updated_at = ? WHERE id = ?",
		payload.Name, payload.Action, payload.Risk, boolInt(enabled), payload.Description, nowRFC3339(), id)
	s.policyGroupItem(c, id)
}

func (s *Server) createPolicyGroup(c *gin.Context) {
	var payload struct {
		Name        string `json:"name"`
		Action      string `json:"action"`
		Risk        string `json:"risk"`
		Enabled     *bool  `json:"enabled"`
		Description string `json:"description"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Name == "" {
		fail(c, http.StatusBadRequest, "invalid_name", "name is required")
		return
	}
	if payload.Action == "" {
		payload.Action = "block"
	}
	if payload.Risk == "" {
		payload.Risk = "medium"
	}
	if payload.Action != "block" && payload.Action != "audit_only" {
		fail(c, http.StatusBadRequest, "invalid_action", "action must be block or audit_only")
		return
	}
	if payload.Risk != "low" && payload.Risk != "medium" && payload.Risk != "high" {
		fail(c, http.StatusBadRequest, "invalid_risk", "risk must be low, medium or high")
		return
	}
	if len([]rune(payload.Description)) > 512 {
		fail(c, http.StatusBadRequest, "invalid_description", "description is too long")
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	now := nowRFC3339()
	result, err := s.store.Exec("INSERT INTO content_policy_groups(name, action, risk, enabled, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		payload.Name, payload.Action, payload.Risk, boolInt(enabled), payload.Description, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "policy_group_name_conflict", "policy group name already exists")
		return
	}
	id, _ := result.LastInsertId()
	c.Params = append(c.Params, gin.Param{Key: "id", Value: itoa(id)})
	view, _ := s.policyGroupView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) listSensitiveWords(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	query := `SELECT w.id, w.policy_group_id, g.name, w.word, w.normalized_word, w.enabled, w.remark, w.created_at, w.updated_at
		FROM content_sensitive_words w LEFT JOIN content_policy_groups g ON g.id = w.policy_group_id WHERE 1=1`
	args := []any{}
	if group := c.Query("policyGroupId"); group != "" {
		query += " AND w.policy_group_id = ?"
		args = append(args, group)
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		query += " AND (w.word LIKE ? OR w.remark LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	if enabled := strings.TrimSpace(c.Query("enabled")); enabled == "true" {
		query += " AND w.enabled = 1"
	} else if enabled == "false" {
		query += " AND w.enabled = 0"
	}
	var total int64
	if index := strings.Index(query, "WHERE 1=1"); index >= 0 {
		countQuery := "SELECT COUNT(*) FROM content_sensitive_words w WHERE 1=1" + query[index+len("WHERE 1=1"):]
		_ = s.store.QueryRow(countQuery, args...).Scan(&total)
	}
	query += " ORDER BY w.id DESC LIMIT ? OFFSET ?"
	args = append(args, pageSize, offset)
	rows, _ := s.store.Query(query, args...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, group int64
			var word, normalized, remark, created, updated, groupName string
			var enabled int
			if rows.Scan(&id, &group, &groupName, &word, &normalized, &enabled, &remark, &created, &updated) == nil {
				items = append(items, gin.H{"id": id, "policyGroupID": group, "policyGroupName": groupName,
					"word": word, "normalizedWord": normalized, "enabled": enabled != 0, "remark": remark,
					"createdAt": created, "updatedAt": updated})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) sensitiveWordView(id int64) (gin.H, error) {
	var group int64
	var groupName, word, normalized, remark, created, updated string
	var enabled int
	err := s.store.QueryRow(`SELECT w.policy_group_id, COALESCE(g.name,''), w.word, w.normalized_word,
		w.enabled, w.remark, w.created_at, w.updated_at FROM content_sensitive_words w
		LEFT JOIN content_policy_groups g ON g.id = w.policy_group_id WHERE w.id = ?`, id).
		Scan(&group, &groupName, &word, &normalized, &enabled, &remark, &created, &updated)
	if err != nil {
		return nil, err
	}
	return gin.H{"id": id, "policyGroupID": group, "policyGroupName": groupName, "word": word,
		"normalizedWord": normalized, "enabled": enabled != 0, "remark": remark,
		"createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) createSensitiveWord(c *gin.Context) {
	var payload struct {
		PolicyGroupID int64    `json:"policyGroupId"`
		Words         []string `json:"words"`
		Word          string   `json:"word"`
		Enabled       *bool    `json:"enabled"`
		Remark        string   `json:"remark"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if len(payload.Words) == 0 && payload.Word != "" {
		payload.Words = []string{payload.Word}
	}
	if payload.PolicyGroupID <= 0 || len(payload.Words) == 0 {
		fail(c, http.StatusBadRequest, "invalid_sensitive_word", "policyGroupId and word are required")
		return
	}
	items := make([]any, 0)
	ids := make([]int64, 0, len(payload.Words))
	now := nowRFC3339()
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	for _, word := range payload.Words {
		normalized := strings.ToLower(strings.TrimSpace(word))
		if normalized == "" {
			continue
		}
		if len([]rune(normalized)) > 255 || len([]rune(payload.Remark)) > 255 {
			fail(c, http.StatusBadRequest, "invalid_sensitive_word", "word and remark must be at most 255 characters")
			return
		}
		result, err := s.store.Exec(`INSERT OR IGNORE INTO content_sensitive_words
			(policy_group_id, word, normalized_word, enabled, remark, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			payload.PolicyGroupID, strings.TrimSpace(word), normalized, boolInt(enabled), payload.Remark, now, now)
		if err == nil {
			if id, _ := result.LastInsertId(); id > 0 {
				ids = append(ids, id)
				items = append(items, gin.H{"id": id, "policyGroupID": payload.PolicyGroupID, "word": word,
					"normalizedWord": normalized, "enabled": enabled, "remark": payload.Remark, "createdAt": now, "updatedAt": now})
			}
		}
	}
	if len(payload.Words) == 1 {
		if len(ids) == 0 {
			fail(c, http.StatusConflict, "sensitive_word_conflict", "word already exists in this policy group")
			return
		}
		if view, err := s.sensitiveWordView(ids[0]); err == nil {
			c.JSON(http.StatusCreated, view)
			return
		}
	}
	c.JSON(http.StatusCreated, gin.H{"items": items, "total": len(items)})
}

func (s *Server) sensitiveWordItem(c *gin.Context, id int64) {
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM content_sensitive_words WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	var payload struct {
		Word          string `json:"word"`
		Enabled       *bool  `json:"enabled"`
		Remark        string `json:"remark"`
		PolicyGroupID *int64 `json:"policyGroupId"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.PolicyGroupID != nil {
		_, _ = s.store.Exec(`UPDATE content_sensitive_words SET policy_group_id = ?, word = ?, normalized_word = ?,
			enabled = ?, remark = ?, updated_at = ? WHERE id = ?`,
			*payload.PolicyGroupID, payload.Word, strings.ToLower(payload.Word), boolInt(enabled), payload.Remark, nowRFC3339(), id)
	} else {
		_, _ = s.store.Exec(`UPDATE content_sensitive_words SET word = ?, normalized_word = ?, enabled = ?, remark = ?, updated_at = ? WHERE id = ?`,
			payload.Word, strings.ToLower(payload.Word), boolInt(enabled), payload.Remark, nowRFC3339(), id)
	}
	view, err := s.sensitiveWordView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "sensitive_word_not_found", "sensitive word not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) wordImport(c *gin.Context) {
	s.contentImport(c, false)
}

func (s *Server) listSemanticSamples(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	if group := strings.TrimSpace(c.Query("policyGroupId")); group != "" {
		where = append(where, "s.policy_group_id = ?")
		args = append(args, group)
	}
	if status := strings.TrimSpace(c.Query("vectorStatus")); status != "" {
		where = append(where, "s.vector_status = ?")
		args = append(args, status)
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "s.text_ciphertext LIKE ?")
		args = append(args, "%"+keyword+"%")
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_semantic_samples s WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT s.id, s.policy_group_id, g.name, s.text_ciphertext, s.enabled, s.remark,
		s.vector_status, s.vector_dim, s.created_at, s.updated_at
		FROM content_semantic_samples s LEFT JOIN content_policy_groups g ON g.id = s.policy_group_id
		WHERE `+clause+` ORDER BY s.id DESC LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, group int64
			var text, remark, vectorStatus, created, updated, groupName string
			var vectorDim int64
			var enabled int
			if rows.Scan(&id, &group, &groupName, &text, &enabled, &remark, &vectorStatus, &vectorDim, &created, &updated) == nil {
				items = append(items, gin.H{"id": id, "policyGroupID": group, "policyGroupName": groupName,
					"text": strings.TrimPrefix(text, "plain:"), "enabled": enabled != 0, "remark": remark,
					"vectorStatus": vectorStatus, "vectorDim": vectorDim, "createdAt": created, "updatedAt": updated})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) createSemanticSample(c *gin.Context) {
	var payload struct {
		PolicyGroupID int64  `json:"policyGroupID"`
		Text          string `json:"text"`
		Remark        string `json:"remark"`
		Enabled       *bool  `json:"enabled"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.PolicyGroupID <= 0 || strings.TrimSpace(payload.Text) == "" {
		fail(c, http.StatusBadRequest, "invalid_sample", "policyGroupId and text are required")
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO content_semantic_samples
		(policy_group_id, text_ciphertext, normalized_text_ciphertext, vector_dim, vector_status, enabled, remark, created_at, updated_at)
		VALUES (?, ?, ?, 0, 'pending', ?, ?, ?, ?)`, payload.PolicyGroupID, "plain:"+payload.Text,
		"plain:"+strings.ToLower(strings.TrimSpace(payload.Text)), boolInt(enabled), payload.Remark, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "sample_create_failed", "could not create review sample")
		return
	}
	id, _ := result.LastInsertId()
	view, _ := s.semanticSampleView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) semanticSampleItem(c *gin.Context, id int64) {
	if _, err := s.semanticSampleView(id); err != nil {
		fail(c, http.StatusNotFound, "sample_not_found", "review sample not found")
		return
	}
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM content_semantic_samples WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodGet {
		view, _ := s.semanticSampleView(id)
		c.JSON(http.StatusOK, view)
		return
	}
	var payload struct {
		PolicyGroupID *int64 `json:"policyGroupID"`
		Text          string `json:"text"`
		Enabled       *bool  `json:"enabled"`
		Remark        string `json:"remark"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.PolicyGroupID != nil {
		_, _ = s.store.Exec(`UPDATE content_semantic_samples SET policy_group_id = ?, text_ciphertext = ?, normalized_text_ciphertext = ?,
			vector_ciphertext = NULL, vector_dim = 0, vector_status = 'pending', enabled = ?, remark = ?, updated_at = ? WHERE id = ?`,
			*payload.PolicyGroupID, "plain:"+payload.Text, "plain:"+strings.ToLower(payload.Text), boolInt(enabled), payload.Remark, nowRFC3339(), id)
	} else {
		_, _ = s.store.Exec(`UPDATE content_semantic_samples SET text_ciphertext = ?, normalized_text_ciphertext = ?,
			vector_ciphertext = NULL, vector_dim = 0, vector_status = 'pending', enabled = ?, remark = ?, updated_at = ? WHERE id = ?`,
			"plain:"+payload.Text, "plain:"+strings.ToLower(payload.Text), boolInt(enabled), payload.Remark, nowRFC3339(), id)
	}
	view, _ := s.semanticSampleView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) semanticSampleView(id int64) (gin.H, error) {
	var group, dim int64
	var text, remark, status, created, updated, groupName string
	var enabled int
	err := s.store.QueryRow(`SELECT s.policy_group_id, COALESCE(g.name,''), s.text_ciphertext, s.enabled, s.remark,
		s.vector_status, s.vector_dim, s.created_at, s.updated_at
		FROM content_semantic_samples s LEFT JOIN content_policy_groups g ON g.id = s.policy_group_id WHERE s.id = ?`, id).
		Scan(&group, &groupName, &text, &enabled, &remark, &status, &dim, &created, &updated)
	if err != nil {
		return nil, err
	}
	return gin.H{"id": id, "policyGroupID": group, "policyGroupName": groupName,
		"text": strings.TrimPrefix(text, "plain:"), "enabled": enabled != 0, "remark": remark,
		"vectorStatus": status, "vectorDim": dim, "createdAt": created, "updatedAt": updated}, nil
}

func (s *Server) complianceStatistics(c *gin.Context) {
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column, operator string }{
		{"from", "occurred_at", ">="}, {"to", "occurred_at", "<="},
		{"action", "action", "="}, {"risk", "risk", "="}, {"requestModel", "request_model", "="},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" "+item.operator+" ?")
			args = append(args, value)
		}
	}
	clause := strings.Join(where, " AND ")
	var audits int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_audits WHERE "+clause, args...).Scan(&audits)
	byAction := map[string]int64{"allow": 0, "audit_only": 0, "block": 0, "drop_history": 0, "error": 0}
	rows, _ := s.store.Query("SELECT action, COUNT(*) FROM content_audits WHERE "+clause+" GROUP BY action", args...)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var action string
			var count int64
			if rows.Scan(&action, &count) == nil {
				if _, ok := byAction[action]; ok {
					byAction[action] = count
				}
			}
		}
	}
	trend := make([]gin.H, 0)
	trendRows, _ := s.store.Query(`SELECT substr(occurred_at, 1, 10) AS day, COUNT(*)
		FROM content_audits WHERE `+clause+` GROUP BY substr(occurred_at, 1, 10) ORDER BY day`, args...)
	if trendRows != nil {
		defer trendRows.Close()
		for trendRows.Next() {
			var day string
			var count int64
			if trendRows.Scan(&day, &count) == nil {
				trend = append(trend, gin.H{"bucketStart": day + "T00:00:00Z", "count": strconv.FormatInt(count, 10)})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"total": strconv.FormatInt(audits, 10),
		"byAction": gin.H{
			"allow": strconv.FormatInt(byAction["allow"], 10), "audit_only": strconv.FormatInt(byAction["audit_only"], 10),
			"block": strconv.FormatInt(byAction["block"], 10), "drop_history": strconv.FormatInt(byAction["drop_history"], 10),
			"error": strconv.FormatInt(byAction["error"], 10),
		},
		"trend": trend,
	})
}

func (s *Server) listContentAudits(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column string }{
		{"action", "action"}, {"risk", "risk"}, {"detector", "findings_json"},
		{"policyGroupId", "policies_json"}, {"keyword", "request_id"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			if item.column == "findings_json" {
				where = append(where, "findings_json LIKE ?")
				value = "%\"detector\":\"" + value + "\"%"
			} else if item.column == "policies_json" {
				where = append(where, "policies_json LIKE ?")
				value = "%\"id\":" + value + "%"
			} else if item.query == "keyword" {
				where = append(where, "request_id LIKE ?")
				value = "%" + value + "%"
			} else {
				where = append(where, item.column+" = ?")
			}
			args = append(args, value)
		}
	}
	clause := strings.Join(where, " AND ")
	rows, _ := s.store.Query(`SELECT id, occurred_at, request_id, request_model, client_protocol, user_id, api_key_id,
		findings_json, policies_json, risk, action, status_code, history_drop_count
		FROM content_audits WHERE `+clause+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, status, historyDrops int64
			var requestID, model, clientProtocol, findingsRaw, policiesRaw, risk, action, occurred string
			var userID, apiKeyID sql.NullInt64
			if rows.Scan(&id, &occurred, &requestID, &model, &clientProtocol, &userID, &apiKeyID,
				&findingsRaw, &policiesRaw, &risk, &action, &status, &historyDrops) == nil {
				items = append(items, gin.H{
					"id": id, "occurredAt": occurred, "requestID": requestID, "requestModel": model,
					"clientProtocol": clientProtocol, "userID": nullableInt(userID), "apiKeyID": nullableInt(apiKeyID),
					"findings": normalizeAuditFindings(findingsRaw), "policies": normalizeAuditPolicies(policiesRaw),
					"risk": risk, "action": action, "statusCode": status, "historyDropCount": historyDrops,
				})
			}
		}
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_audits WHERE "+clause, args...).Scan(&total)
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func normalizeAuditFindings(raw string) []map[string]any {
	var input []map[string]any
	_ = json.Unmarshal([]byte(raw), &input)
	result := make([]map[string]any, 0, len(input))
	for _, item := range input {
		result = append(result, map[string]any{
			"detector":      firstNonEmptyString(item["detector"], "keyword"),
			"policyName":    firstNonEmptyString(item["policyName"], item["policy"], ""),
			"evidence":      firstNonEmptyString(item["evidence"], item["word"], ""),
			"action":        firstNonEmptyString(item["action"], "audit_only"),
			"risk":          firstNonEmptyString(item["risk"], "low"),
			"policyGroupID": firstIntValue(item["policyGroupID"], 1),
			"evidenceID":    firstIntValue(item["evidenceID"], 0),
		})
	}
	return result
}

func normalizeAuditPolicies(raw string) []map[string]any {
	var input []map[string]any
	_ = json.Unmarshal([]byte(raw), &input)
	result := make([]map[string]any, 0, len(input))
	for _, item := range input {
		result = append(result, map[string]any{
			"id": firstIntValue(item["id"], 1), "name": firstNonEmptyString(item["name"], item["policyName"], "Policy"),
			"action": firstNonEmptyString(item["action"], "audit_only"), "risk": firstNonEmptyString(item["risk"], "low"),
		})
	}
	return result
}

func firstNonEmptyString(values ...any) string {
	for _, value := range values {
		if text, ok := value.(string); ok && text != "" {
			return text
		}
	}
	return ""
}

func firstIntValue(value any, fallback int64) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case int:
		return int64(typed)
	case int64:
		return typed
	}
	return fallback
}

func (s *Server) contentAuditDetail(c *gin.Context, id int64) {
	var occurred, requestID, model, clientProtocol, findingsRaw, policiesRaw, risk, action string
	var status, historyDrops int64
	var userID, apiKeyID sql.NullInt64
	if err := s.store.QueryRow(`SELECT occurred_at, request_id, request_model, client_protocol, user_id, api_key_id,
		findings_json, policies_json, risk, action, status_code, history_drop_count FROM content_audits WHERE id = ?`, id).
		Scan(&occurred, &requestID, &model, &clientProtocol, &userID, &apiKeyID, &findingsRaw, &policiesRaw,
			&risk, &action, &status, &historyDrops); err != nil {
		fail(c, http.StatusNotFound, "content_audit_not_found", "content audit not found")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id": id, "occurredAt": occurred, "requestID": requestID, "requestModel": model,
		"clientProtocol": clientProtocol, "userID": nullableInt(userID), "apiKeyID": nullableInt(apiKeyID),
		"findings": normalizeAuditFindings(findingsRaw), "policies": normalizeAuditPolicies(policiesRaw),
		"risk": risk, "action": action, "statusCode": status, "historyDropCount": historyDrops,
	})
}

func (s *Server) listMaskingRules(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	rows, _ := s.store.Query(`SELECT id, name, match_type, pattern_ciphertext, replacement, enabled, created_at, updated_at
		FROM content_masking_rules ORDER BY id LIMIT ? OFFSET ?`, pageSize, offset)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name, matchType, pattern, replacement, created, updated string
			var enabled int
			if rows.Scan(&id, &name, &matchType, &pattern, &replacement, &enabled, &created, &updated) == nil {
				if matchType == "literal" {
					matchType = "text"
				} else if matchType == "regexp" {
					matchType = "regex"
				}
				items = append(items, gin.H{"id": id, "name": name, "matchType": matchType,
					"replacement": replacement, "enabled": enabled != 0, "replyRestore": false})
			}
		}
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_masking_rules").Scan(&total)
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) createMaskingRule(c *gin.Context) {
	var payload struct {
		Name        string `json:"name"`
		MatchType   string `json:"matchType"`
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
		Enabled     *bool  `json:"enabled"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Name == "" || payload.Pattern == "" {
		fail(c, http.StatusBadRequest, "invalid_masking_rule", "name and pattern are required")
		return
	}
	if payload.MatchType == "" {
		payload.MatchType = "text"
	}
	if payload.MatchType == "literal" {
		payload.MatchType = "text"
	}
	if payload.Replacement == "" {
		payload.Replacement = "[REDACTED]"
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	now := nowRFC3339()
	result, err := s.store.Exec("INSERT INTO content_masking_rules(name, match_type, pattern_ciphertext, replacement, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		payload.Name, payload.MatchType, "plain:"+payload.Pattern, payload.Replacement, boolInt(enabled), now, now)
	if err != nil {
		fail(c, http.StatusConflict, "masking_rule_create_failed", "could not create masking rule")
		return
	}
	id, _ := result.LastInsertId()
	c.JSON(http.StatusCreated, gin.H{"id": id, "name": payload.Name, "matchType": payload.MatchType,
		"replacement": payload.Replacement, "enabled": enabled, "replyRestore": false})
}

func (s *Server) maskingRuleItem(c *gin.Context, id int64) {
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM content_masking_rules WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodGet {
		var name, matchType, pattern, replacement, created, updated string
		var enabled int
		if err := s.store.QueryRow(`SELECT name, match_type, pattern_ciphertext, replacement, enabled, created_at, updated_at
			FROM content_masking_rules WHERE id = ?`, id).Scan(&name, &matchType, &pattern, &replacement, &enabled, &created, &updated); err != nil {
			fail(c, http.StatusNotFound, "masking_rule_not_found", "masking rule not found")
			return
		}
		if matchType == "literal" {
			matchType = "text"
		}
		c.JSON(http.StatusOK, gin.H{"id": id, "name": name, "matchType": matchType, "pattern": strings.TrimPrefix(pattern, "plain:"),
			"replacement": replacement, "enabled": enabled != 0, "replyRestore": false})
		return
	}
	var payload struct {
		Name        string `json:"name"`
		MatchType   string `json:"matchType"`
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
		Enabled     *bool  `json:"enabled"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	if payload.MatchType == "" {
		payload.MatchType = "text"
	}
	if payload.MatchType == "literal" {
		payload.MatchType = "text"
	}
	_, _ = s.store.Exec("UPDATE content_masking_rules SET name = ?, match_type = ?, pattern_ciphertext = ?, replacement = ?, enabled = ?, updated_at = ? WHERE id = ?",
		payload.Name, payload.MatchType, "plain:"+payload.Pattern, payload.Replacement, boolInt(enabled), nowRFC3339(), id)
	c.JSON(http.StatusOK, gin.H{"id": id, "name": payload.Name, "matchType": payload.MatchType,
		"replacement": payload.Replacement, "enabled": enabled, "replyRestore": false})
}

func (s *Server) listMaskingLogs(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	rows, _ := s.store.Query(`SELECT id, request_id, occurred_at, request_model, client_protocol, stream, status,
		duration_ms, replacement_count, restored_count, findings_json, failure_code
		FROM content_masking_events ORDER BY id DESC LIMIT ? OFFSET ?`, pageSize, offset)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, duration, replacement, restored int64
			var requestID, occurred, model, clientProtocol, status, findings, failureCode string
			var stream int
			if rows.Scan(&id, &requestID, &occurred, &model, &clientProtocol, &stream, &status, &duration,
				&replacement, &restored, &findings, &failureCode) == nil {
				if status == "succeeded" {
					status = "masked"
				}
				var rawFindings []maskingFindingOutput
				_ = json.Unmarshal([]byte(findings), &rawFindings)
				outputFindings := make([]gin.H, 0, len(rawFindings))
				for range rawFindings {
					outputFindings = append(outputFindings, gin.H{"type": "custom", "count": 1, "restoredCount": 0})
				}
				if len(outputFindings) == 0 && replacement > 0 {
					outputFindings = append(outputFindings, gin.H{"type": "custom", "count": replacement, "restoredCount": restored})
				}
				item := gin.H{"requestID": requestID, "occurredAt": occurred, "requestModel": model,
					"clientProtocol": clientProtocol, "stream": stream != 0, "status": status, "durationMs": duration,
					"replacementCount": replacement, "restoredCount": restored, "findings": outputFindings}
				if failureCode != "" {
					item["failureCode"] = failureCode
				}
				items = append(items, item)
			}
		}
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_masking_events").Scan(&total)
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

type maskingFindingOutput struct {
	Rule string `json:"rule"`
}

func (s *Server) previewMasking(c *gin.Context) {
	var payload struct {
		Text    string `json:"text"`
		Content string `json:"content"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Text == "" {
		payload.Text = payload.Content
	}
	masked := payload.Text
	replacements := make([]any, 0)
	rows, _ := s.store.Query("SELECT name, match_type, pattern_ciphertext, replacement FROM content_masking_rules WHERE enabled = 1 ORDER BY id")
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var name, matchType, pattern, replacement string
			if rows.Scan(&name, &matchType, &pattern, &replacement) == nil {
				pattern = strings.TrimPrefix(pattern, "plain:")
				if pattern != "" && strings.Contains(masked, pattern) {
					masked = strings.ReplaceAll(masked, pattern, replacement)
					replacements = append(replacements, gin.H{"rule": name, "replacement": replacement})
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"text": masked, "masked": masked, "replacements": replacements, "findings": replacements})
}

func (s *Server) bulkDelete(c *gin.Context, table string) {
	var payload struct {
		IDs       []int64 `json:"ids"`
		SampleIDs []int64 `json:"sampleIDs"`
		WordIDs   []int64 `json:"wordIDs"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	ids := payload.IDs
	if len(ids) == 0 {
		ids = payload.SampleIDs
	}
	if len(ids) == 0 {
		ids = payload.WordIDs
	}
	for _, id := range ids {
		_, _ = s.store.Exec("DELETE FROM "+table+" WHERE id = ?", id)
	}
	c.JSON(http.StatusOK, gin.H{"deleted": len(ids)})
}

func (s *Server) addTask(kind, trigger, status string) int64 {
	now := nowRFC3339()
	result, _ := s.store.Exec(`INSERT INTO task_records
		(type, trigger, status, created_at, started_at, finished_at, processed, total, unit, error_code, parameters, result, expires_at, artifact_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'items', '', '{}', '{}', ?, ?)`,
		kind, trigger, status, now, now, now, time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339Nano),
		time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339Nano))
	id, _ := result.LastInsertId()
	return id
}
