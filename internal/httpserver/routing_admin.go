package httpserver

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

type smartSampleInput struct {
	Label          string   `json:"label"`
	Text           string   `json:"text"`
	Threshold      *float64 `json:"threshold"`
	Remark         string   `json:"remark"`
	GenerateVector *bool    `json:"generateVector"`
}

func (s *Server) handleRoutingAdmin(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/admin/smart-routing/samples":
		if c.Request.Method == http.MethodPost {
			s.createSmartSample(c, identity)
		} else {
			s.listSmartSamples(c)
		}
		return true
	case "/api/v1/admin/smart-routing/samples/:id":
		s.smartSampleItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/smart-routing/samples/bulk":
		if c.Request.Method == http.MethodDelete {
			s.bulkDelete(c, "smart_route_samples")
			return true
		}
		s.bulkCreateSmartSamples(c, identity)
		return true
	case "/api/v1/admin/smart-routing/decisions":
		s.listSmartDecisions(c)
		return true
	case "/api/v1/admin/smart-routing/decisions/:id":
		s.smartDecisionDetail(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/smart-routing/statistics":
		s.smartStatistics(c)
		return true
	case "/api/v1/admin/smart-routing/preview":
		s.previewSmartRouting(c)
		return true
	case "/api/v1/admin/smart-routing/decision-service/preview",
		"/api/v1/admin/smart-routing/decision-service/test":
		s.previewDecisionService(c)
		return true
	case "/api/v1/admin/smart-routing/vector-tasks":
		s.vectorTasks(c, "smart_routing")
		return true
	case "/api/v1/admin/smart-routing/vector-tasks/current":
		s.currentVectorTask(c, "smart_routing")
		return true
	case "/api/v1/admin/smart-routing/vector-tasks/:id", "/api/v1/admin/smart-routing/vector-tasks/:id/cancel":
		s.vectorTaskItem(c, c.Param("id"), "smart_routing")
		return true
	case "/api/v1/admin/request-routes/templates":
		if c.Request.Method == http.MethodPost {
			s.createRouteTemplate(c, identity)
		} else {
			s.listRouteTemplates(c)
		}
		return true
	case "/api/v1/admin/request-routes/templates/:id":
		s.routeTemplateItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/request-routes/current":
		s.currentRequestRoutes(c)
		return true
	case "/api/v1/admin/request-routes/preview-diff":
		s.previewRouteDiff(c)
		return true
	case "/api/v1/admin/request-routes/apply":
		s.applyRequestRoutes(c)
		return true
	case "/api/v1/admin/request-routes/test":
		s.testRequestRoutes(c, identity)
		return true
	}
	return false
}

func (s *Server) listSmartSamples(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"deleted_at IS NULL"}
	args := []any{}
	if label := strings.TrimSpace(c.Query("label")); label != "" {
		where = append(where, "label = ?")
		args = append(args, label)
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "text_ciphertext LIKE ?")
		args = append(args, "%"+keyword+"%")
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM smart_route_samples WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM smart_route_samples WHERE "+clause+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.smartSampleView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) smartSampleView(id int64) (gin.H, error) {
	var label, text, remark, created, updated string
	var threshold sql.NullFloat64
	var seed sql.NullString
	var author sql.NullInt64
	var vectorDim sql.NullInt64
	err := s.store.QueryRow(`SELECT label, text_ciphertext, threshold, remark, seed_key, author_id, vector_dim, created_at, updated_at
		FROM smart_route_samples WHERE id = ? AND deleted_at IS NULL`, id).
		Scan(&label, &text, &threshold, &remark, &seed, &author, &vectorDim, &created, &updated)
	if err != nil {
		return nil, err
	}
	if label != "simple" && label != "complex" {
		label = "simple"
	}
	var thresholdValue any
	if threshold.Valid {
		thresholdValue = threshold.Float64
	}
	seedKey := ""
	if seed.Valid {
		seedKey = seed.String
	}
	return gin.H{
		"id": id, "seedKey": seedKey, "label": label, "text": strings.TrimPrefix(text, "plain:"),
		"threshold": thresholdValue, "remark": remark, "authorID": nullableInt(author), "vectorDim": nullableInt(vectorDim),
		"createdAt": created, "updatedAt": updated,
	}, nil
}

func (s *Server) createSmartSample(c *gin.Context, identity *Identity) {
	var payload smartSampleInput
	if !bindJSON(c, &payload) {
		return
	}
	if message := validateSmartSampleInput(payload.Label, payload.Text); message != "" {
		fail(c, http.StatusBadRequest, "invalid_sample", message)
		return
	}
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO smart_route_samples
		(label, text_ciphertext, normalized_text_ciphertext, vector_dim, threshold, remark, author_id, created_at, updated_at)
		VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)`, payload.Label, "plain:"+payload.Text,
		"plain:"+strings.ToLower(strings.TrimSpace(payload.Text)), nullableFloat(payload.Threshold),
		payload.Remark, identity.User.ID, now, now)
	if err != nil {
		fail(c, http.StatusConflict, "sample_create_failed", "could not create sample")
		return
	}
	id, _ := result.LastInsertId()
	if payload.GenerateVector != nil && *payload.GenerateVector && s.gateway.VectorServiceConfigured() {
		if taskID, taskErr := s.createVectorTask("smart_routing", 1); taskErr == nil {
			s.runVectorTask(taskID, "smart_routing", []vectorTaskSample{{ID: id, Text: payload.Text}})
		}
	}
	view, _ := s.smartSampleView(id)
	c.JSON(http.StatusCreated, view)
}

func validateSmartSampleInput(label, text string) string {
	if label != "simple" && label != "complex" {
		return "label must be simple or complex"
	}
	if strings.TrimSpace(text) == "" || len([]rune(text)) > 65536 {
		return "text must contain 1 to 65536 characters"
	}
	return ""
}

func nullableFloat(value *float64) any {
	if value == nil {
		return nil
	}
	return *value
}

func (s *Server) bulkCreateSmartSamples(c *gin.Context, identity *Identity) {
	var payload struct {
		Label           string   `json:"label"`
		Texts           []string `json:"texts"`
		Remark          string   `json:"remark"`
		GenerateVectors bool     `json:"generateVectors"`
		Samples         []struct {
			Label string `json:"label"`
			Text  string `json:"text"`
		} `json:"samples"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if len(payload.Texts) == 0 && len(payload.Samples) > 0 {
		for _, sample := range payload.Samples {
			payload.Texts = append(payload.Texts, sample.Text)
		}
		if payload.Label == "" {
			payload.Label = payload.Samples[0].Label
		}
	}
	if len(payload.Texts) == 0 || len(payload.Texts) > 500 || validateSmartSampleInput(payload.Label, "x") != "" {
		fail(c, http.StatusBadRequest, "invalid_bulk_sample", "label and 1 to 500 sample texts are required")
		return
	}
	items := make([]any, 0, len(payload.Texts))
	created := make([]vectorTaskSample, 0, len(payload.Texts))
	now := nowRFC3339()
	for _, text := range payload.Texts {
		if validateSmartSampleInput(payload.Label, text) != "" {
			fail(c, http.StatusBadRequest, "invalid_sample_text", "sample text is empty or too long")
			return
		}
		result, err := s.store.Exec(`INSERT INTO smart_route_samples
			(label, text_ciphertext, normalized_text_ciphertext, vector_dim, remark, author_id, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, ?, ?, ?)`, payload.Label, "plain:"+text,
			"plain:"+strings.ToLower(strings.TrimSpace(text)), payload.Remark, identity.User.ID, now, now)
		if err != nil {
			continue
		}
		if id, _ := result.LastInsertId(); id > 0 {
			created = append(created, vectorTaskSample{ID: id, Text: text})
			view, _ := s.smartSampleView(id)
			items = append(items, view)
		}
	}
	if payload.GenerateVectors && len(created) > 0 && s.gateway.VectorServiceConfigured() {
		if taskID, taskErr := s.createVectorTask("smart_routing", len(created)); taskErr == nil {
			s.runVectorTask(taskID, "smart_routing", created)
			items = items[:0]
			for _, sample := range created {
				if view, err := s.smartSampleView(sample.ID); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusCreated, items)
}

func (s *Server) smartSampleItem(c *gin.Context, id int64) {
	if _, err := s.smartSampleView(id); err != nil {
		fail(c, http.StatusNotFound, "sample_not_found", "sample not found")
		return
	}
	if c.Request.Method == http.MethodDelete {
		now := nowRFC3339()
		_, _ = s.store.Exec("UPDATE smart_route_samples SET deleted_at = ?, updated_at = ? WHERE id = ?", now, now, id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodGet {
		view, _ := s.smartSampleView(id)
		c.JSON(http.StatusOK, view)
		return
	}
	var payload smartSampleInput
	if !bindJSON(c, &payload) {
		return
	}
	if message := validateSmartSampleInput(payload.Label, payload.Text); message != "" {
		fail(c, http.StatusBadRequest, "invalid_sample", message)
		return
	}
	if payload.Threshold != nil {
		_, _ = s.store.Exec(`UPDATE smart_route_samples SET label = ?, text_ciphertext = ?, normalized_text_ciphertext = ?,
			threshold = ?, remark = ?, vector_ciphertext = NULL, vector_dim = 0, updated_at = ? WHERE id = ?`,
			payload.Label, "plain:"+payload.Text, "plain:"+strings.ToLower(strings.TrimSpace(payload.Text)),
			*payload.Threshold, payload.Remark, nowRFC3339(), id)
	} else {
		_, _ = s.store.Exec(`UPDATE smart_route_samples SET label = ?, text_ciphertext = ?, normalized_text_ciphertext = ?,
			remark = ?, vector_ciphertext = NULL, vector_dim = 0, updated_at = ? WHERE id = ?`,
			payload.Label, "plain:"+payload.Text, "plain:"+strings.ToLower(strings.TrimSpace(payload.Text)),
			payload.Remark, nowRFC3339(), id)
	}
	view, _ := s.smartSampleView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) listSmartDecisions(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column string }{
		{"routeLabel", "route_label"}, {"selectedModel", "selected_model"},
		{"decisionSource", "decision_source"}, {"decisionProvider", "decision_provider"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" = ?")
			args = append(args, value)
		}
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "(request_id LIKE ? OR selected_model LIKE ?)")
		args = append(args, "%"+keyword+"%", "%"+keyword+"%")
	}
	if value := c.Query("realRequest"); value == "true" || value == "false" {
		where = append(where, "real_request = ?")
		args = append(args, map[string]int{"true": 1, "false": 0}[value])
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM smart_route_decision_logs WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM smart_route_decision_logs WHERE "+clause+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.smartDecisionView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) smartDecisionView(id int64) (gin.H, error) {
	var group, prompt, completion, total, cached, latency, inputDecision, outputDecision, calls int64
	var requestID, label, model, source, fallback, normalized, factorsRaw, created, errorMessage string
	var provider, decisionModel string
	var confidence, score, highest, second, margin float64
	var real, succeeded int
	var diagnostic, probabilities sql.NullString
	err := s.store.QueryRow(`SELECT request_id, route_label, confidence, selected_group_id, selected_model,
		decision_source, route_score, highest_label_score, second_label_score, confidence_margin, fallback_reason,
		fallback_diagnostic_ciphertext, matched_factors_ciphertext, latency_ms, error_message, real_request,
		prompt_tokens, completion_tokens, total_tokens, cached_tokens, created_at, decision_provider, decision_model,
		probabilities_ciphertext, decision_input_tokens, decision_output_tokens, decision_call_count,
		decision_succeeded, normalized_text_ciphertext FROM smart_route_decision_logs WHERE id = ?`, id).
		Scan(&requestID, &label, &confidence, &group, &model, &source, &score, &highest, &second, &margin,
			&fallback, &diagnostic, &factorsRaw, &latency, &errorMessage, &real, &prompt, &completion,
			&total, &cached, &created, &provider, &decisionModel, &probabilities, &inputDecision,
			&outputDecision, &calls, &succeeded, &normalized)
	if err != nil {
		return nil, err
	}
	factors := make([]gateway.SmartRouteFactor, 0)
	_ = json.Unmarshal([]byte(factorsRaw), &factors)
	view := gin.H{
		"id": id, "requestID": requestID, "routeLabel": label, "confidence": confidence,
		"selectedGroupID": group, "selectedModel": model, "modelCandidates": []string{},
		"decisionSource": source, "routeScore": score, "highestLabelScore": highest,
		"secondLabelScore": second, "confidenceMargin": margin, "fallbackReason": fallback,
		"latencyMS": latency, "normalizedText": strings.TrimPrefix(normalized, "plain:"),
		"matchedFactors": factors, "realRequest": real != 0, "errorMessage": errorMessage,
		"promptTokens": prompt, "completionTokens": completion, "totalTokens": total,
		"cachedTokens": cached, "createdAt": created, "decisionProvider": provider,
		"decisionModel": decisionModel, "decisionInputTokens": inputDecision,
		"decisionOutputTokens": outputDecision, "decisionCallCount": calls, "decisionSucceeded": succeeded != 0,
	}
	if diagnostic.Valid && diagnostic.String != "" {
		view["fallbackDiagnostic"] = parseRawJSON(diagnostic.String)
	}
	if probabilities.Valid && probabilities.String != "" {
		var values map[string]float64
		if json.Unmarshal([]byte(probabilities.String), &values) == nil {
			view["probabilities"] = values
		}
	}
	return view, nil
}

func (s *Server) smartDecisionDetail(c *gin.Context, id int64) {
	view, err := s.smartDecisionView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "decision_not_found", "decision not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

type smartMetrics struct {
	DecisionCount               int64 `json:"decisionCount"`
	RealRequestCount            int64 `json:"realRequestCount"`
	FailedCount                 int64 `json:"failedCount"`
	PromptTokens                int64 `json:"promptTokens"`
	CompletionTokens            int64 `json:"completionTokens"`
	TotalTokens                 int64 `json:"totalTokens"`
	CachedTokens                int64 `json:"cachedTokens"`
	LatencyMSSum                int64 `json:"latencyMSSum"`
	DecisionServiceCalls        int64 `json:"decisionServiceCalls"`
	DecisionServiceSuccesses    int64 `json:"decisionServiceSuccesses"`
	DecisionServiceFallbacks    int64 `json:"decisionServiceFallbacks"`
	DecisionServiceInputTokens  int64 `json:"decisionServiceInputTokens"`
	DecisionServiceOutputTokens int64 `json:"decisionServiceOutputTokens"`
}

const smartMetricsSelect = `COUNT(*), COALESCE(SUM(CASE WHEN real_request = 1 THEN 1 ELSE 0 END),0),
	COALESCE(SUM(CASE WHEN decision_succeeded = 0 THEN 1 ELSE 0 END),0), COALESCE(SUM(prompt_tokens),0),
	COALESCE(SUM(completion_tokens),0), COALESCE(SUM(total_tokens),0), COALESCE(SUM(cached_tokens),0),
	COALESCE(SUM(latency_ms),0), COALESCE(SUM(decision_call_count),0),
	COALESCE(SUM(CASE WHEN decision_succeeded = 1 THEN 1 ELSE 0 END),0),
	COALESCE(SUM(CASE WHEN fallback_reason <> '' THEN 1 ELSE 0 END),0),
	COALESCE(SUM(decision_input_tokens),0), COALESCE(SUM(decision_output_tokens),0)`

func (m *smartMetrics) scanDest() []any {
	return []any{&m.DecisionCount, &m.RealRequestCount, &m.FailedCount, &m.PromptTokens,
		&m.CompletionTokens, &m.TotalTokens, &m.CachedTokens, &m.LatencyMSSum,
		&m.DecisionServiceCalls, &m.DecisionServiceSuccesses, &m.DecisionServiceFallbacks,
		&m.DecisionServiceInputTokens, &m.DecisionServiceOutputTokens}
}

func (s *Server) smartStatistics(c *gin.Context) {
	where, args := smartStatisticsFilter(c)
	var metrics smartMetrics
	_ = s.store.QueryRow("SELECT "+smartMetricsSelect+" FROM smart_route_decision_logs WHERE "+where, args...).
		Scan(metrics.scanDest()...)
	average := int64(0)
	if metrics.DecisionCount > 0 {
		average = metrics.TotalTokens / metrics.DecisionCount
	}
	complexCount, simpleCount, embeddingCount := int64(0), int64(0), int64(0)
	_ = s.store.QueryRow(`SELECT COALESCE(SUM(CASE WHEN route_label = 'complex' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN route_label = 'simple' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN decision_source IN ('embedding','jev','context') THEN 1 ELSE 0 END),0)
		FROM smart_route_decision_logs WHERE `+where, args...).Scan(&complexCount, &simpleCount, &embeddingCount)
	rate := func(value int64) float64 {
		if metrics.DecisionCount == 0 {
			return 0
		}
		return float64(value) / float64(metrics.DecisionCount)
	}
	c.JSON(http.StatusOK, gin.H{
		"decisionCount": metrics.DecisionCount, "realRequestCount": metrics.RealRequestCount,
		"failedCount": metrics.FailedCount, "promptTokens": metrics.PromptTokens,
		"completionTokens": metrics.CompletionTokens, "totalTokens": metrics.TotalTokens,
		"cachedTokens": metrics.CachedTokens, "latencyMSSum": metrics.LatencyMSSum,
		"averageTokens": average, "complexRate": rate(complexCount), "simpleRate": rate(simpleCount),
		"embeddingRate":        rate(embeddingCount),
		"byRoute":              s.smartMetricsGroup("route_label", where, args),
		"bySource":             s.smartMetricsGroup("decision_source", where, args),
		"byModel":              s.smartMetricsGroup("selected_model", where, args),
		"decisionServiceCalls": metrics.DecisionServiceCalls, "decisionServiceSuccesses": metrics.DecisionServiceSuccesses,
		"decisionServiceFallbacks":    metrics.DecisionServiceFallbacks,
		"decisionServiceInputTokens":  metrics.DecisionServiceInputTokens,
		"decisionServiceOutputTokens": metrics.DecisionServiceOutputTokens,
	})
}

func smartStatisticsFilter(c *gin.Context) (string, []any) {
	where := []string{"1=1"}
	args := []any{}
	if from := strings.TrimSpace(c.Query("from")); from != "" {
		where = append(where, "created_at >= ?")
		args = append(args, from)
	}
	if to := strings.TrimSpace(c.Query("to")); to != "" {
		where = append(where, "created_at <= ?")
		args = append(args, to)
	}
	for _, key := range []string{"routeLabel", "decisionSource", "decisionProvider"} {
		if value := strings.TrimSpace(c.Query(key)); value != "" {
			column := map[string]string{"routeLabel": "route_label", "decisionSource": "decision_source", "decisionProvider": "decision_provider"}[key]
			where = append(where, column+" = ?")
			args = append(args, value)
		}
	}
	return strings.Join(where, " AND "), args
}

func (s *Server) smartMetricsGroup(column, where string, args []any) []gin.H {
	rows, _ := s.store.Query("SELECT COALESCE("+column+",''), "+smartMetricsSelect+
		" FROM smart_route_decision_logs WHERE "+where+" GROUP BY COALESCE("+column+",'') ORDER BY COUNT(*) DESC", args...)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var name string
			var metrics smartMetrics
			dest := append([]any{&name}, metrics.scanDest()...)
			if rows.Scan(dest...) == nil {
				items = append(items, gin.H{
					"name": name, "decisionCount": metrics.DecisionCount, "realRequestCount": metrics.RealRequestCount,
					"failedCount": metrics.FailedCount, "promptTokens": metrics.PromptTokens,
					"completionTokens": metrics.CompletionTokens, "totalTokens": metrics.TotalTokens,
					"cachedTokens": metrics.CachedTokens, "latencyMSSum": metrics.LatencyMSSum,
				})
			}
		}
	}
	return items
}

func (s *Server) previewSmartRouting(c *gin.Context) {
	var payload struct {
		Text               string `json:"text"`
		Prompt             string `json:"prompt"`
		PreviousRouteLabel string `json:"previousRouteLabel"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	text := payload.Text
	if text == "" {
		text = payload.Prompt
	}
	decision, code := s.gateway.PreviewSmartRoute(text, payload.PreviousRouteLabel)
	if code != "" {
		fail(c, http.StatusConflict, code, "smart routing is disabled; enable it before running a preview")
		return
	}
	c.JSON(http.StatusOK, decision)
}

func (s *Server) previewDecisionService(c *gin.Context) {
	var payload struct {
		Text     string `json:"text"`
		HasTools bool   `json:"hasTools"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	raw := s.setting("smart_routing.decision_service")
	var settings map[string]any
	_ = json.Unmarshal([]byte(raw), &settings)
	if len(settings) == 0 || !boolValue(settings["configured"]) {
		fail(c, http.StatusConflict, "decision_service_unconfigured", "decision service is not configured")
		return
	}
	decision, code := s.gateway.PreviewSmartRoute(payload.Text, "")
	if code != "" {
		fail(c, http.StatusConflict, code, "smart routing is not enabled")
		return
	}
	decision.Source = "context"
	c.JSON(http.StatusOK, decision)
}

func (s *Server) listRouteTemplates(c *gin.Context) {
	rows, _ := s.store.Query(`SELECT t.id, t.name, t.format_version, t.payload, COALESCE(u.username,''), t.created_at
		FROM request_route_templates t LEFT JOIN users u ON u.id = t.created_by ORDER BY t.id DESC`)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, version int64
			var name, payload, createdBy, created string
			if rows.Scan(&id, &name, &version, &payload, &createdBy, &created) == nil {
				parsed := parseRawJSON(payload)
				summary := gin.H{"routingMode": "", "maxConcurrency": 1}
				if object, ok := parsed.(map[string]any); ok {
					if smart, ok := object["smartRouting"].(map[string]any); ok {
						summary["routingMode"] = stringValue(smart["routingMode"])
					}
					if gatewayConfig, ok := object["gateway"].(map[string]any); ok {
						summary["maxConcurrency"] = intValue(gatewayConfig["maxConcurrency"])
					}
				}
				items = append(items, gin.H{
					"id": id, "name": name, "formatVersion": version, "createdBy": createdBy,
					"createdAt": created, "summary": summary,
				})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "maxTemplates": 100, "maxPayloadBytes": 1 << 20})
}

func (s *Server) createRouteTemplate(c *gin.Context, identity *Identity) {
	var payload struct {
		Name    string         `json:"name"`
		Payload map[string]any `json:"payload"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.Name) != payload.Name || len([]rune(payload.Name)) > 128 {
		fail(c, http.StatusBadRequest, "invalid_name", "name is required and must be at most 128 characters")
		return
	}
	raw, _ := json.Marshal(payload.Payload)
	if len(raw) > 1<<20 {
		fail(c, http.StatusRequestEntityTooLarge, "route_template_too_large", "route template exceeds 1 MiB")
		return
	}
	var count int
	_ = s.store.QueryRow("SELECT COUNT(*) FROM request_route_templates").Scan(&count)
	if count >= 100 {
		fail(c, http.StatusConflict, "route_template_limit", "route template limit reached")
		return
	}
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO request_route_templates(name, format_version, payload, created_by, created_at)
		VALUES (?, 1, ?, ?, ?)`, payload.Name, string(raw), identity.User.ID, now)
	if err != nil {
		fail(c, http.StatusConflict, "template_create_failed", "a route template with this name already exists")
		return
	}
	id, _ := result.LastInsertId()
	c.JSON(http.StatusCreated, gin.H{"id": id, "name": payload.Name, "formatVersion": 1, "payload": payload.Payload,
		"createdBy": identity.User.Username, "createdAt": now})
}

func (s *Server) routeTemplateItem(c *gin.Context, id int64) {
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM request_route_templates WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	var name, payload, createdBy, created string
	var version int64
	if err := s.store.QueryRow(`SELECT t.name, t.format_version, t.payload, COALESCE(u.username,''), t.created_at
		FROM request_route_templates t LEFT JOIN users u ON u.id = t.created_by WHERE t.id = ?`, id).
		Scan(&name, &version, &payload, &createdBy, &created); err != nil {
		fail(c, http.StatusNotFound, "template_not_found", "template not found")
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "name": name, "formatVersion": version, "payload": parseRawJSON(payload),
		"createdBy": createdBy, "createdAt": created})
}

func (s *Server) currentRequestRoutes(c *gin.Context) {
	c.JSON(http.StatusOK, s.routeSnapshot())
}

func (s *Server) routeSnapshot() gin.H {
	var root map[string]any
	_ = json.Unmarshal(requestRoutesCurrentJSON, &root)
	config, _ := root["config"].(map[string]any)
	s.mergeRouteSettings(config)
	source := gin.H{"kind": "custom", "driftCount": 0}
	if raw := s.setting("request_routes.applied_source"); raw != "" {
		var stored gin.H
		if json.Unmarshal([]byte(raw), &stored) == nil {
			source = stored
		}
	}
	return gin.H{"config": config, "baseline": s.routeBaseline(), "appliedSource": source, "canEdit": true}
}

func (s *Server) mergeRouteSettings(config map[string]any) {
	merge := func(section, key string) map[string]any {
		target, _ := config[section].(map[string]any)
		if target == nil {
			target = map[string]any{}
			config[section] = target
		}
		raw := s.setting(key)
		var stored map[string]any
		if raw != "" && json.Unmarshal([]byte(raw), &stored) == nil {
			for name, value := range stored {
				if name != "runtimeEnabled" && name != "runtimeError" {
					target[name] = value
				}
			}
		}
		return target
	}
	masking := merge("masking", "content_masking.settings")
	var customRules int
	_ = s.store.QueryRow("SELECT COUNT(*) FROM content_masking_custom_rules").Scan(&customRules)
	masking["customRuleCount"] = customRules
	compliance := merge("compliance", "content_compliance.settings")
	readMerged := func(key string, base map[string]any) map[string]any {
		result := map[string]any{}
		for name, value := range base {
			result[name] = value
		}
		var stored map[string]any
		if json.Unmarshal([]byte(s.setting(key)), &stored) == nil {
			for name, value := range stored {
				if name != "runtimeError" {
					result[name] = value
				}
			}
		}
		return result
	}
	guardrailBase, _ := compliance["guardrail"].(map[string]any)
	compliance["guardrail"] = readMerged("content_compliance.model_moderation", guardrailBase)
	smart := merge("smartRouting", "smart_routing.policy")
	decisionBase, _ := smart["decisionService"].(map[string]any)
	smart["decisionService"] = readMerged("smart_routing.decision_service", decisionBase)
	merge("gateway", "gateway.settings")
	if gatewayConfig, ok := config["gateway"].(map[string]any); ok {
		for _, key := range []string{"accessBaseURL", "allowedCidrs", "apiKeyRevealEnabled", "managementApiGlobalConcurrency",
			"managementApiTokenConcurrency", "sourceIpHeader", "trustedProxies", "upstreamProxy", "upstreamRetryEnabled"} {
			delete(gatewayConfig, key)
		}
	}
	groups := make([]gin.H, 0)
	rows, _ := s.store.Query("SELECT id, name, protocol_type, note FROM model_groups ORDER BY id")
	if rows != nil {
		for rows.Next() {
			var id int64
			var name, protocol, note string
			if rows.Scan(&id, &name, &protocol, &note) == nil {
				models := make([]string, 0)
				memberRows, _ := s.store.Query("SELECT request_model_name FROM model_group_members WHERE model_group_id = ? ORDER BY sort, id", id)
				if memberRows != nil {
					for memberRows.Next() {
						var member string
						if memberRows.Scan(&member) == nil {
							models = append(models, member)
						}
					}
					_ = memberRows.Close()
				}
				groups = append(groups, gin.H{"id": id, "name": name, "protocolType": protocol, "models": models})
			}
		}
		_ = rows.Close()
	}
	config["modelGroups"] = groups
	userGroups := make([]gin.H, 0)
	groupRows, _ := s.store.Query("SELECT id, name, enabled, is_default FROM user_groups ORDER BY id")
	if groupRows != nil {
		for groupRows.Next() {
			var id int64
			var name string
			var enabled, isDefault int
			if groupRows.Scan(&id, &name, &enabled, &isDefault) == nil {
				userGroups = append(userGroups, gin.H{"id": id, "name": name, "enabled": enabled != 0, "isDefault": isDefault != 0})
			}
		}
		_ = groupRows.Close()
	}
	config["userGroups"] = userGroups
	policyGroups := make([]gin.H, 0)
	policyRows, _ := s.store.Query("SELECT id, name, enabled FROM content_policy_groups ORDER BY id")
	if policyRows != nil {
		for policyRows.Next() {
			var id int64
			var name string
			var enabled int
			if policyRows.Scan(&id, &name, &enabled) == nil {
				policyGroups = append(policyGroups, gin.H{"id": id, "name": name, "enabled": enabled != 0})
			}
		}
		_ = policyRows.Close()
	}
	compliance["policyGroups"] = policyGroups
	var enabledAccounts, healthy int
	_ = s.store.QueryRow("SELECT COUNT(*), COALESCE(SUM(CASE WHEN health_status = 'available' THEN 1 ELSE 0 END),0) FROM upstream_accounts WHERE enabled = 1").
		Scan(&enabledAccounts, &healthy)
	dispatch, _ := config["dispatch"].(map[string]any)
	if dispatch != nil {
		dispatch["enabledAccountCount"] = enabledAccounts
		dispatch["healthyAccountCount"] = healthy
		if gatewayRaw := s.setting("gateway.settings"); gatewayRaw != "" {
			var gatewayConfig map[string]any
			if json.Unmarshal([]byte(gatewayRaw), &gatewayConfig) == nil {
				dispatch["protocolConversionEnabled"] = boolValue(gatewayConfig["protocolConversionEnabled"])
			}
		}
	}
	auditStorage, _ := config["auditStorage"].(map[string]any)
	if auditStorage != nil {
		body := map[string]any{"enabled": false, "configured": false, "requestMaxKiB": 1024,
			"responseMaxKiB": 1024, "retentionDays": 30}
		_ = json.Unmarshal([]byte(s.setting("body_audit.settings")), &body)
		auditStorage["bodyAudit"] = gin.H{
			"enabled": boolValue(body["enabled"]), "configured": boolValue(body["configured"]),
			"requestMaxKiB": intValue(body["requestMaxKiB"]), "responseMaxKiB": intValue(body["responseMaxKiB"]),
			"retentionDays": intValue(body["retentionDays"]),
		}
	}
}

func (s *Server) routeBaseline() map[string]string {
	keys := []string{"content_compliance.model_moderation", "content_compliance.settings", "gateway.settings",
		"content_masking.settings", "smart_routing.decision_service", "smart_routing.policy"}
	result := map[string]string{}
	for _, key := range keys {
		sum := sha256.Sum256([]byte(key + "\x00" + s.setting(key)))
		result[key] = hex.EncodeToString(sum[:])
	}
	return result
}

type routeDiffChange struct {
	Section      string `json:"section"`
	Field        string `json:"field"`
	Label        string `json:"label"`
	CurrentValue string `json:"currentValue"`
	TargetValue  string `json:"targetValue"`
}

type routeBlockingIssue struct {
	Code    string `json:"code"`
	Section string `json:"section"`
	Message string `json:"message"`
}

func (s *Server) previewRouteDiff(c *gin.Context) {
	var payload struct {
		Draft    map[string]any `json:"draft"`
		Baseline []struct {
			Key           string `json:"key"`
			ExpectedValue string `json:"expectedValue"`
		} `json:"baseline"`
		TemplateID *int64 `json:"templateID"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	current := s.routeSnapshot()
	config, _ := current["config"].(map[string]any)
	currentBaseline, _ := current["baseline"].(map[string]string)
	conflicts := make([]gin.H, 0)
	for _, item := range payload.Baseline {
		if currentBaseline[item.Key] != item.ExpectedValue {
			conflicts = append(conflicts, gin.H{"key": item.Key, "label": item.Key,
				"currentValue": currentBaseline[item.Key], "expectedValue": item.ExpectedValue})
		}
	}
	changes := routeChanges(config, payload.Draft)
	issues := validateRouteDraft(s, payload.Draft)
	response := gin.H{"baseline": currentBaseline, "changes": changes, "blockingIssues": issues, "canApply": len(issues) == 0}
	if len(conflicts) > 0 {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"code": "route_baseline_conflict", "message": "route baseline changed; refresh before applying",
			"details": gin.H{"conflicts": conflicts, "preview": response},
		})
		return
	}
	c.JSON(http.StatusOK, response)
}

func routeChanges(current, draft map[string]any) []routeDiffChange {
	fields := []string{
		"masking.enabled", "masking.replyRestore", "masking.builtInTypes.cnMobile", "masking.builtInTypes.cnResidentID",
		"masking.builtInTypes.email", "masking.builtInTypes.credential", "masking.builtInTypes.bankCard",
		"masking.builtInTypes.ipAddress", "compliance.enabled", "compliance.keywordEnabled", "compliance.semanticEnabled",
		"compliance.semanticThreshold", "compliance.modelModerationEnabled", "compliance.guardrail.engine",
		"compliance.guardrail.inputEnabled", "compliance.guardrail.outputEnabled", "compliance.guardrail.accountID",
		"compliance.guardrail.accountModelID", "compliance.guardrail.policyGroupID", "smartRouting.enabled",
		"smartRouting.routingMode", "smartRouting.autoModelName", "smartRouting.simpleModelGroupID",
		"smartRouting.complexModelGroupID", "smartRouting.routeThreshold", "smartRouting.minimumConfidenceMargin",
		"smartRouting.topK", "smartRouting.jev.fallbackModelGroupID", "gateway.maxConcurrency", "gateway.queueSize",
		"gateway.queueTimeoutSeconds", "gateway.requestTimeoutSeconds", "gateway.streamIdleTimeoutSeconds",
		"gateway.maxBodyMb",
	}
	changes := make([]routeDiffChange, 0)
	for _, path := range fields {
		before := routeValue(current, path)
		after := routeValue(draft, path)
		if routeValueString(before) == routeValueString(after) {
			continue
		}
		changes = append(changes, routeDiffChange{Section: strings.Split(path, ".")[0], Field: path, Label: path,
			CurrentValue: routeValueString(before), TargetValue: routeValueString(after)})
	}
	return changes
}

func routeValue(root map[string]any, path string) any {
	var current any = root
	for _, segment := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[segment]
	}
	return current
}

func routeValueString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	default:
		raw, _ := json.Marshal(typed)
		return string(raw)
	}
}

func validateRouteDraft(s *Server, draft map[string]any) []routeBlockingIssue {
	issues := make([]routeBlockingIssue, 0)
	add := func(section, code, message string) {
		issues = append(issues, routeBlockingIssue{Code: code, Section: section, Message: message})
	}
	if draft == nil {
		add("config", "draft_required", "route draft is required")
		return issues
	}
	if intValue(routeValue(draft, "gateway.maxConcurrency")) < 1 {
		add("gateway", "max_concurrency_invalid", "max concurrency must be at least 1")
	}
	for _, path := range []string{"gateway.queueTimeoutSeconds", "gateway.requestTimeoutSeconds", "gateway.streamIdleTimeoutSeconds", "gateway.maxBodyMb"} {
		if intValue(routeValue(draft, path)) < 1 {
			add("gateway", "gateway_limit_invalid", path+" must be at least 1")
		}
	}
	if strings.TrimSpace(stringValue(routeValue(draft, "smartRouting.autoModelName"))) == "" {
		add("smartRouting", "auto_model_required", "auto model name is required")
	}
	if boolValue(routeValue(draft, "smartRouting.enabled")) {
		for _, field := range []string{"smartRouting.simpleModelGroupID", "smartRouting.complexModelGroupID"} {
			groupID := int64(intValue(routeValue(draft, field)))
			var count int
			_ = s.store.QueryRow("SELECT COUNT(*) FROM model_groups WHERE id = ?", groupID).Scan(&count)
			if groupID <= 0 || count == 0 {
				add("smartRouting", "model_group_not_found", field+" does not reference an existing model group")
			}
		}
		for _, field := range []string{"smartRouting.routeThreshold", "smartRouting.minimumConfidenceMargin"} {
			value, ok := numberValue(routeValue(draft, field))
			if !ok || value < 0 || value > 1 {
				add("smartRouting", "threshold_invalid", field+" must be between 0 and 1")
			}
		}
		topK := intValue(routeValue(draft, "smartRouting.topK"))
		if topK < 1 || topK > 20 {
			add("smartRouting", "top_k_invalid", "topK must be between 1 and 20")
		}
	}
	if boolValue(routeValue(draft, "compliance.enabled")) {
		threshold, ok := numberValue(routeValue(draft, "compliance.semanticThreshold"))
		if !ok || threshold < 0 || threshold > 1 {
			add("compliance", "semantic_threshold_invalid", "semantic threshold must be between 0 and 1")
		}
	}
	return issues
}

func numberValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case json.Number:
		parsed, err := typed.Float64()
		return parsed, err == nil
	default:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(stringValue(value)), 64)
		return parsed, err == nil
	}
}

func (s *Server) applyRequestRoutes(c *gin.Context) {
	var payload struct {
		Draft      map[string]any `json:"draft"`
		TemplateID *int64         `json:"templateID"`
		Baseline   []struct {
			Key           string `json:"key"`
			ExpectedValue string `json:"expectedValue"`
		} `json:"baseline"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	current := s.routeSnapshot()
	currentBaseline, _ := current["baseline"].(map[string]string)
	for _, item := range payload.Baseline {
		if currentBaseline[item.Key] != item.ExpectedValue {
			fail(c, http.StatusConflict, "route_baseline_conflict", "route baseline changed; refresh before applying")
			return
		}
	}
	if issues := validateRouteDraft(s, payload.Draft); len(issues) > 0 {
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, gin.H{
			"code": "route_apply_blocked", "message": "route draft has blocking issues",
			"details": gin.H{"blockingIssues": issues},
		})
		return
	}
	if err := s.saveRouteDraft(payload.Draft); err != nil {
		fail(c, http.StatusInternalServerError, "route_apply_failed", err.Error())
		return
	}
	source := gin.H{"kind": "custom", "appliedAt": nowRFC3339(), "driftCount": 0}
	if payload.TemplateID != nil && *payload.TemplateID > 0 {
		var name string
		if s.store.QueryRow("SELECT name FROM request_route_templates WHERE id = ?", *payload.TemplateID).Scan(&name) == nil {
			source = gin.H{"kind": "template", "templateID": *payload.TemplateID, "templateName": name,
				"appliedAt": nowRFC3339(), "driftCount": 0}
		}
	}
	_ = s.setSetting("request_routes.applied_source", source)
	c.JSON(http.StatusOK, s.routeSnapshot())
}

func (s *Server) saveRouteDraft(draft map[string]any) error {
	if draft == nil {
		return fmt.Errorf("route draft is required")
	}
	save := func(key string, value any) error {
		if value == nil {
			return nil
		}
		return s.setSetting(key, value)
	}
	currentMasking := s.routeDraftSetting("content_masking.settings")
	if section, ok := draft["masking"].(map[string]any); ok {
		for _, key := range []string{"enabled", "replyRestore", "builtInTypes"} {
			currentMasking[key] = section[key]
		}
		currentMasking["configured"] = true
		currentMasking["runtimeEnabled"] = boolValue(section["enabled"])
	}
	if err := save("content_masking.settings", currentMasking); err != nil {
		return err
	}
	currentCompliance := s.routeDraftSetting("content_compliance.settings")
	if section, ok := draft["compliance"].(map[string]any); ok {
		for _, key := range []string{"enabled", "keywordEnabled", "semanticEnabled", "semanticThreshold", "modelModerationEnabled"} {
			currentCompliance[key] = section[key]
		}
		currentCompliance["configured"] = true
		currentCompliance["runtimeEnabled"] = boolValue(section["enabled"])
	}
	if err := save("content_compliance.settings", currentCompliance); err != nil {
		return err
	}
	currentModeration := s.routeDraftSetting("content_compliance.model_moderation")
	if guardrail, ok := routeValue(draft, "compliance.guardrail").(map[string]any); ok {
		for _, key := range []string{"engine", "inputEnabled", "outputEnabled", "accountID", "accountModelID", "policyGroupID"} {
			currentModeration[key] = guardrail[key]
		}
		currentModeration["configured"] = intValue(guardrail["accountID"]) > 0 && intValue(guardrail["accountModelID"]) > 0
	}
	if err := save("content_compliance.model_moderation", currentModeration); err != nil {
		return err
	}
	if smart, ok := draft["smartRouting"].(map[string]any); ok {
		currentSmart := s.routeDraftSetting("smart_routing.policy")
		for _, key := range []string{"enabled", "routingMode", "autoModelName", "simpleModelGroupID",
			"complexModelGroupID", "routeThreshold", "minimumConfidenceMargin", "topK"} {
			currentSmart[key] = smart[key]
		}
		currentSmart["configured"] = true
		currentSmart["runtimeEnabled"] = boolValue(smart["enabled"])
		currentSmart["runtimeError"] = ""
		if err := save("smart_routing.policy", currentSmart); err != nil {
			return err
		}
		if jev, ok := smart["jev"].(map[string]any); ok {
			if err := save("smart_routing.decision_service.jev", jev); err != nil {
				return err
			}
		}
	}
	if gatewayDraft, ok := draft["gateway"].(map[string]any); ok {
		currentGateway := s.routeDraftSetting("gateway.settings")
		for _, key := range []string{"maxConcurrency", "queueSize", "queueTimeoutSeconds", "requestTimeoutSeconds",
			"streamIdleTimeoutSeconds", "maxBodyMb"} {
			currentGateway[key] = gatewayDraft[key]
		}
		if err := save("gateway.settings", currentGateway); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) routeDraftSetting(key string) map[string]any {
	value := map[string]any{}
	if raw := s.setting(key); raw != "" {
		_ = json.Unmarshal([]byte(raw), &value)
	}
	return value
}

func (s *Server) testRequestRoutes(c *gin.Context, identity *Identity) {
	var payload struct {
		Draft          map[string]any `json:"draft"`
		KeyID          int64          `json:"keyID"`
		Scenario       string         `json:"scenario"`
		Protocol       string         `json:"protocol"`
		Text           string         `json:"text"`
		SpecifiedModel string         `json:"specifiedModel"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.KeyID <= 0 || strings.TrimSpace(payload.Text) == "" {
		fail(c, http.StatusBadRequest, "invalid_request", "keyID and text are required")
		return
	}
	var envelope string
	if err := s.store.QueryRow("SELECT key_envelope FROM api_keys WHERE id = ?", payload.KeyID).Scan(&envelope); err != nil {
		fail(c, http.StatusBadRequest, "invalid_key", "API key not found")
		return
	}
	_ = envelope
	model := strings.TrimSpace(payload.SpecifiedModel)
	if payload.Scenario == "" || payload.Scenario == "auto" {
		model = stringValue(routeValue(payload.Draft, "smartRouting.autoModelName"))
		if model == "" {
			var raw string
			_ = s.store.QueryRow("SELECT value FROM settings WHERE key = 'smart_routing.policy'").Scan(&raw)
			var policy map[string]any
			_ = json.Unmarshal([]byte(raw), &policy)
			model = stringValue(policy["autoModelName"])
		}
	}
	body, _ := json.Marshal(map[string]any{"model": model, "messages": []any{map[string]any{"role": "user", "content": payload.Text}}})
	logicalRoute := "/v1/chat/completions"
	switch payload.Protocol {
	case "openai_responses":
		logicalRoute = "/v1/responses"
		body, _ = json.Marshal(map[string]any{"model": model, "input": payload.Text})
	case "anthropic_messages":
		logicalRoute = "/v1/messages"
		body, _ = json.Marshal(map[string]any{"model": model, "max_tokens": 128,
			"messages": []any{map[string]any{"role": "user", "content": payload.Text}}})
	}
	started := time.Now()
	requestID, status, reply, selectedModel, errorCode, errorMessage, nodeIDs :=
		s.gateway.RouteTest(c.Request.Context(), payload.KeyID, logicalRoute, body, payload.Draft)
	c.JSON(http.StatusOK, gin.H{
		"status": status, "requestID": requestID, "durationMs": time.Since(started).Milliseconds(),
		"reply": truncateRouteReply(reply), "model": selectedModel, "nodeIDs": nodeIDs,
		"errorCode": errorCode, "errorMessage": errorMessage,
	})
	_ = identity
}

func truncateRouteReply(value string) string {
	if len(value) > 64*1024 {
		return value[:64*1024]
	}
	return value
}

func (s *Server) handleTaskAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/tasks":
		s.listTasks(c)
		return true
	case "/api/v1/admin/tasks/runtime":
		categories := []string{"concurrency_minutes", "call_logs", "call_log_attempts", "call_log_endpoints",
			"deleted_resource_labels", "smart_route_decisions", "smart_route_statistics", "content_audits",
			"content_masking_events", "body_audit_access_events", "upstream_health_events", "management_api_audits"}
		items := make([]gin.H, 0, len(categories))
		for _, category := range categories {
			count := s.taskCategoryCount(category)
			items = append(items, gin.H{"category": category, "deleted": strconv.FormatInt(count, 10), "limitReached": false, "failed": false})
		}
		now := time.Now().UTC()
		cutoff := now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano)
		var waiting, running int64
		_ = s.store.QueryRow("SELECT COUNT(*) FROM task_records WHERE type LIKE '%export%' AND status = 'pending'").Scan(&waiting)
		_ = s.store.QueryRow("SELECT COUNT(*) FROM task_records WHERE type LIKE '%export%' AND status = 'running'").Scan(&running)
		c.JSON(http.StatusOK, gin.H{
			"lastCheckAt": now.Format(time.RFC3339Nano), "lastSuccessAt": now.Format(time.RFC3339Nano), "historyWriteFailed": false,
			"lastResult":    gin.H{"cutoff": cutoff, "auditCutoff": cutoff, "items": items},
			"exportWaiting": waiting, "exportRunning": running,
		})
		return true
	case "/api/v1/admin/tasks/:id", "/api/v1/admin/tasks/:id/cancel", "/api/v1/admin/tasks/:id/download":
		s.taskItem(c, PathID(c, "id"))
		return true
	}
	return false
}

func (s *Server) taskCategoryCount(category string) int64 {
	queries := map[string]string{
		"call_logs":                "SELECT COUNT(*) FROM call_logs WHERE started_at_ms < ?",
		"call_log_attempts":        "SELECT COUNT(*) FROM call_log_attempts",
		"call_log_endpoints":       "SELECT COUNT(*) FROM call_log_endpoints",
		"deleted_resource_labels":  "SELECT COUNT(*) FROM deleted_resource_labels",
		"smart_route_decisions":    "SELECT COUNT(*) FROM smart_route_decision_logs WHERE created_at < ?",
		"smart_route_statistics":   "SELECT COUNT(*) FROM smart_route_daily_statistics WHERE day < ?",
		"content_audits":           "SELECT COUNT(*) FROM content_audits WHERE occurred_at < ?",
		"content_masking_events":   "SELECT COUNT(*) FROM content_masking_events WHERE occurred_at < ?",
		"body_audit_access_events": "SELECT COUNT(*) FROM body_audit_access_events WHERE occurred_at < ?",
		"upstream_health_events":   "SELECT COUNT(*) FROM upstream_health_events WHERE occurred_at < ?",
		"management_api_audits":    "SELECT COUNT(*) FROM management_api_audit_logs WHERE occurred_at < ?",
	}
	query := queries[category]
	if query == "" {
		return 0
	}
	var count int64
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
	if strings.Contains(query, "started_at_ms") {
		_ = s.store.QueryRow(query, cutoff.UnixMilli()).Scan(&count)
	} else {
		_ = s.store.QueryRow(query, cutoff.Format(time.RFC3339Nano)).Scan(&count)
	}
	return count
}

func (s *Server) listTasks(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := "1=1"
	args := []any{}
	if kind := strings.TrimSpace(c.Query("type")); kind != "" {
		where += " AND type = ?"
		args = append(args, kind)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		where += " AND status = ?"
		args = append(args, status)
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM task_records WHERE "+where, args...).Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM task_records WHERE "+where+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.taskView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) taskView(id int64) (gin.H, error) {
	var kind, trigger, status, created, unit, errorCode, result string
	var processed, total int64
	var started, finished, expires, artifactExpires, cancelRequested sql.NullString
	err := s.store.QueryRow(`SELECT type, trigger, status, created_at, started_at, finished_at, cancel_requested_at,
		expires_at, processed, total, unit, error_code, result, artifact_expires_at FROM task_records WHERE id = ?`, id).
		Scan(&kind, &trigger, &status, &created, &started, &finished, &cancelRequested, &expires,
			&processed, &total, &unit, &errorCode, &result, &artifactExpires)
	if err != nil {
		return nil, err
	}
	if status == "succeeded" {
		status = "completed"
	}
	canCancel := status == "pending" || status == "running"
	canDownload := status == "completed" && (kind == "call_log_export" || kind == "usage_statistics_export")
	artifactState := "none"
	if canDownload {
		artifactState = "available"
	}
	errorMessage := ""
	if errorCode != "" {
		errorMessage = errorCode
	}
	return gin.H{"id": id, "type": kind, "trigger": trigger, "status": status, "createdAt": created,
		"startedAt": nullableString(started), "finishedAt": nullableString(finished), "processed": processed,
		"total": total, "unit": unit, "errorCode": errorCode, "result": parseRawJSON(result),
		"errorMessage": errorMessage, "canCancel": canCancel, "canDownload": canDownload,
		"artifactState": artifactState, "cancelRequestedAt": nullableString(cancelRequested),
		"expiresAt": nullableString(expires), "artifactExpiresAt": nullableString(artifactExpires)}, nil
}

func (s *Server) taskItem(c *gin.Context, id int64) {
	if strings.HasSuffix(c.FullPath(), "/cancel") {
		result, _ := s.store.Exec(`UPDATE task_records SET cancel_requested_at = ?, status = 'cancelled', finished_at = ?
			WHERE id = ? AND status IN ('pending','running')`, nowRFC3339(), nowRFC3339(), id)
		affected, _ := result.RowsAffected()
		if affected == 0 {
			fail(c, http.StatusConflict, "task_not_cancellable", "task is not pending or running")
			return
		}
	}
	item, err := s.taskView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "task_not_found", "task not found")
		return
	}
	if strings.HasSuffix(c.FullPath(), "/download") {
		s.downloadTaskArtifact(c, id, item)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (s *Server) downloadTaskArtifact(c *gin.Context, id int64, item gin.H) {
	kind := stringValue(item["type"])
	filename := "task-" + strconv.FormatInt(id, 10) + ".json"
	if kind == "call_log_export" {
		var buffer bytes.Buffer
		writer := csv.NewWriter(&buffer)
		_ = writer.Write([]string{"id", "request_id", "started_at", "request_model", "api_key_id", "provider",
			"upstream_account_id", "response_status", "input_tokens", "output_tokens", "total_tokens", "cached_tokens", "duration_ms"})
		rows, _ := s.store.Query(`SELECT id, request_id, started_at_ms, COALESCE(request_model,''), COALESCE(api_key_id,0),
			COALESCE(provider,''), COALESCE(upstream_account_id,0), COALESCE(response_status,0), COALESCE(input_tokens,0),
			COALESCE(output_tokens,0), COALESCE(total_tokens,0), COALESCE(cached_tokens,0), duration_ms
			FROM call_logs ORDER BY id`)
		if rows != nil {
			for rows.Next() {
				var id, started, apiKeyID, accountID, status, input, output, total, cached, duration int64
				var requestID []byte
				var model, provider string
				if rows.Scan(&id, &requestID, &started, &model, &apiKeyID, &provider, &accountID, &status,
					&input, &output, &total, &cached, &duration) == nil {
					_ = writer.Write([]string{strconv.FormatInt(id, 10), hex.EncodeToString(requestID),
						time.UnixMilli(started).UTC().Format(time.RFC3339Nano), model, strconv.FormatInt(apiKeyID, 10),
						provider, strconv.FormatInt(accountID, 10), strconv.FormatInt(status, 10),
						strconv.FormatInt(input, 10), strconv.FormatInt(output, 10), strconv.FormatInt(total, 10),
						strconv.FormatInt(cached, 10), strconv.FormatInt(duration, 10)})
				}
			}
			_ = rows.Close()
		}
		writer.Flush()
		filename = "call-logs-" + strconv.FormatInt(id, 10) + ".csv"
		c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
		c.Data(http.StatusOK, "text/csv; charset=utf-8", buffer.Bytes())
		return
	}
	if kind == "usage_statistics_export" {
		rows, _ := s.store.Query(`SELECT user_id, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
			COALESCE(SUM(total_tokens),0), COALESCE(SUM(cached_tokens),0) FROM call_logs GROUP BY user_id ORDER BY user_id`)
		usage := make([]gin.H, 0)
		if rows != nil {
			for rows.Next() {
				var userID, requests, input, output, total, cached int64
				if rows.Scan(&userID, &requests, &input, &output, &total, &cached) == nil {
					usage = append(usage, gin.H{"userId": userID, "username": s.lookupNameColumn("users", userID, "username"),
						"requestCount": requests, "inputTokens": input, "outputTokens": output,
						"totalTokens": total, "cachedTokens": cached})
				}
			}
			_ = rows.Close()
		}
		raw, _ := json.Marshal(gin.H{"generatedAt": nowRFC3339(), "usage": usage})
		filename = "usage-statistics-" + strconv.FormatInt(id, 10) + ".json"
		c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
		c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
		return
	}
	raw, _ := json.Marshal(item)
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}
