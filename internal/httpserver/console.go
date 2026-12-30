package httpserver

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) handleConsole(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/console/api-keys":
		s.handleModelKeyCollection(c, identity.User.ID)
		return true
	case "/api/v1/console/api-keys/:id", "/api/v1/console/api-keys/:id/enable",
		"/api/v1/console/api-keys/:id/disable", "/api/v1/console/api-keys/:id/rotate",
		"/api/v1/console/api-keys/:id/reveal":
		s.handleModelKeyItem(c, identity.User.ID, PathID(c, "id"))
		return true
	case "/api/v1/console/models":
		s.consoleModels(c, identity.User.ID)
		return true
	case "/api/v1/console/call-logs":
		s.consoleCallLogs(c, identity.User.ID)
		return true
	case "/api/v1/console/call-logs/model-options":
		s.consoleCallLogModelOptions(c, identity.User.ID)
		return true
	case "/api/v1/console/usage":
		s.consoleUsage(c, identity.User.ID)
		return true
	case "/api/v1/console/usage/api-keys":
		s.consoleUsageAPIKeys(c, identity.User.ID)
		return true
	case "/api/v1/console/token-quota":
		s.consoleTokenQuota(c, identity.User.ID)
		return true
	case "/api/v1/console/model-playground/chat/completions",
		"/api/v1/console/model-playground/responses",
		"/api/v1/console/model-playground/messages",
		"/api/v1/console/model-playground/images/generations",
		"/api/v1/console/model-playground/images/edits",
		"/api/v1/console/model-playground/audio/transcriptions",
		"/api/v1/console/model-playground/audio/speech":
		s.gateway.ServePlayground(c, identity.User.ID, 0)
		return true
	}
	return false
}

func (s *Server) consoleModels(c *gin.Context, userID int64) {
	page, pageSize, offset := pageParams(c)
	protocolFilter := c.Query("protocolType")
	var groupID int64
	_ = s.store.QueryRow("SELECT user_group_id FROM users WHERE id = ?", userID).Scan(&groupID)
	autoModel := ""
	if raw := s.setting("smart_routing.policy"); raw != "" {
		var policy map[string]any
		if json.Unmarshal([]byte(raw), &policy) == nil && boolValue(policy["enabled"]) {
			autoModel = stringValue(policy["autoModelName"])
		}
	}
	rows, _ := s.store.Query(`SELECT id FROM request_model_definitions
		WHERE external_enabled = 1 AND (? = '' OR protocol_type = ?)
		ORDER BY request_model_name`, protocolFilter, protocolFilter)
	allItems := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) != nil {
				continue
			}
			var protocol, name, rawAttributes string
			if s.store.QueryRow("SELECT protocol_type, request_model_name, attributes FROM request_model_definitions WHERE id = ?", id).
				Scan(&protocol, &name, &rawAttributes) != nil {
				continue
			}
			if !s.gateway.ModelAllowedForGroup(groupID, name) {
				continue
			}
			attributes := map[string]any{}
			_ = json.Unmarshal([]byte(rawAttributes), &attributes)
			attributes = normalizedModelAttributes(attributes, protocol)
			summary := modelAttributeSummary(attributes, protocol)
			protocolList := make([]gin.H, 0)
			seen := map[string]bool{}
			modelRows, _ := s.store.Query("SELECT protocols FROM upstream_account_models WHERE model_definition_id = ? AND enabled = 1", id)
			if modelRows != nil {
				for modelRows.Next() {
					var raw string
					var candidates []string
					if modelRows.Scan(&raw) == nil && json.Unmarshal([]byte(raw), &candidates) == nil {
						for _, candidate := range candidates {
							if clientProtocolAllowed(protocol, candidate) && !seen[candidate] {
								seen[candidate] = true
								protocolList = append(protocolList, gin.H{"protocol": candidate, "attributes": summary})
							}
						}
					}
				}
				_ = modelRows.Close()
			}
			if len(protocolList) == 0 {
				for _, candidate := range defaultModelProtocols(protocol) {
					if clientProtocolAllowed(protocol, candidate) {
						protocolList = append(protocolList, gin.H{"protocol": candidate, "attributes": summary})
					}
				}
			}
			allItems = append(allItems, gin.H{
				"attributes": summary, "protocols": protocolList, "id": name,
				"protocolType": protocol, "smartRouting": name == autoModel && autoModel != "",
			})
		}
	}
	total := len(allItems)
	start := offset
	if start > len(allItems) {
		start = len(allItems)
	}
	end := start + pageSize
	if end > len(allItems) {
		end = len(allItems)
	}
	items := allItems[start:end]
	accessBaseURL, _ := s.gatewaySettings()["accessBaseURL"].(string)
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total, "accessBaseURL": accessBaseURL})
}

func (s *Server) consoleCallLogs(c *gin.Context, userID int64) {
	page, pageSize, offset := pageParams(c)
	where, args, order, ok := s.callLogListFilter(c, userID)
	if !ok {
		return
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM call_logs WHERE "+where, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT id, request_id, started_at_ms, COALESCE(source_ip,''), COALESCE(client_protocol,1), COALESCE(request_model,''),
		COALESCE(provider,''), COALESCE(account_type,''), COALESCE(upstream_account_id,0), COALESCE(upstream_model,''),
		COALESCE(response_status,0), result_kind, COALESCE(upstream_status,0), stream, attempt_count, duration_ms,
		upstream_ms, COALESCE(first_byte_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0),
		COALESCE(total_tokens,0), COALESCE(cached_tokens,0), COALESCE(error_code,''), api_key_id, user_group_id
		FROM call_logs WHERE `+where+order+` LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, started, accountID, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte int64
			var input, output, totalTokens, cached, apiKeyID, groupID int64
			var requestID []byte
			var sourceIP, requestModel, provider, accountType, upstreamModel, errorCode string
			var clientProtocol int64
			if rows.Scan(&id, &requestID, &started, &sourceIP, &clientProtocol, &requestModel, &provider, &accountType, &accountID, &upstreamModel,
				&responseStatus, &resultKind, &upstreamStatus, &stream, &attempts, &duration, &upstreamMS, &firstByte,
				&input, &output, &totalTokens, &cached, &errorCode, &apiKeyID, &groupID) == nil {
				full := s.callLogItem(id, requestID, started, sourceIP, requestModel, provider, accountType, accountID,
					upstreamModel, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte,
					input, output, totalTokens, cached, errorCode, userID, apiKeyID, groupID)
				item := gin.H{}
				for _, key := range []string{"id", "requestId", "startedAtMs", "apiKey", "sourceIp", "clientName",
					"clientProtocol", "requestModel", "resultKind", "responseStatus", "stream", "durationMs",
					"firstByteMs", "inputTokens", "outputTokens", "totalTokens", "cachedTokens"} {
					item[key] = full[key]
				}
				item["clientProtocol"] = callLogProtocolName(int(clientProtocol))
				items = append(items, item)
			}
		}
	}
	retentionDays := 30
	if value, ok := s.gatewaySettings()["logRetentionDays"]; ok {
		if parsed := intValue(value); parsed > 0 {
			retentionDays = parsed
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total, "retentionDays": retentionDays})
}

func (s *Server) consoleCallLogModelOptions(c *gin.Context, userID int64) {
	rows, _ := s.store.Query(`SELECT DISTINCT request_model FROM call_logs
		WHERE user_id = ? AND request_model IS NOT NULL AND request_model <> '' ORDER BY request_model LIMIT 100`, userID)
	models := make([]string, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var model string
			if rows.Scan(&model) == nil {
				models = append(models, model)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"requestModels": models, "hasMore": false})
}

func (s *Server) consoleUsage(c *gin.Context, userID int64) {
	now := time.Now().UTC()
	from := now.Add(-24 * time.Hour)
	to := now
	if value := c.Query("from"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			from = parsed.UTC()
		}
	}
	if value := c.Query("to"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			to = parsed.UTC()
		}
	}
	if from.After(to) {
		from, to = to, from
	}
	if to.Sub(from) > 366*24*time.Hour {
		from = to.Add(-366 * 24 * time.Hour)
	}
	granularity := "hour"
	granularityDuration := time.Hour
	if to.Sub(from) > 24*time.Hour {
		granularity = "day"
		granularityDuration = 24 * time.Hour
	}
	apiKeyID := int64(0)
	if value := strings.TrimSpace(c.Query("apiKeyId")); value != "" {
		apiKeyID, _ = strconv.ParseInt(value, 10, 64)
	}
	groupBy := strings.ToLower(strings.TrimSpace(c.Query("groupBy")))
	if groupBy != "apikey" && groupBy != "apiKey" {
		groupBy = "model"
	} else {
		groupBy = "apiKey"
	}
	offsetMinutes, _ := strconv.Atoi(c.Query("timezoneOffsetMinutes"))
	offset := time.Duration(offsetMinutes) * time.Minute
	where := "user_id = ? AND started_at_ms >= ? AND started_at_ms <= ?"
	args := []any{userID, from.UnixMilli(), to.UnixMilli()}
	if apiKeyID > 0 {
		where += " AND api_key_id = ?"
		args = append(args, apiKeyID)
	}
	var requests, input, output, total, cached int64
	_ = s.store.QueryRow(`SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(total_tokens),0), COALESCE(SUM(cached_tokens),0) FROM call_logs WHERE `+where, args...).
		Scan(&requests, &input, &output, &total, &cached)
	type usageRow struct {
		started int64
		key     string
		total   int64
	}
	rows, _ := s.store.Query("SELECT started_at_ms, COALESCE(request_model,''), COALESCE(api_key_id,0), COALESCE(total_tokens,0) FROM call_logs WHERE "+where, args...)
	records := make([]usageRow, 0)
	totalsBySeries := map[string]int64{}
	names := map[string]string{}
	if rows != nil {
		for rows.Next() {
			var started, keyID, tokens int64
			var model string
			if rows.Scan(&started, &model, &keyID, &tokens) != nil {
				continue
			}
			key := model
			names[key] = model
			if key == "" {
				key = "unknown"
				names[key] = "Unknown model"
			}
			if groupBy == "apiKey" {
				if keyID == 0 {
					key = "admin-playground"
					names[key] = "Admin playground"
				} else {
					key = "api-key:" + strconv.FormatInt(keyID, 10)
					var name string
					if s.store.QueryRow("SELECT name FROM api_keys WHERE id = ?", keyID).Scan(&name) == nil {
						names[key] = name
					} else {
						names[key] = "Deleted API Key"
					}
				}
			}
			records = append(records, usageRow{started: started, key: key, total: tokens})
			totalsBySeries[key] += tokens
		}
		_ = rows.Close()
	}
	type seriesTotal struct {
		key   string
		total int64
	}
	seriesTotals := make([]seriesTotal, 0, len(totalsBySeries))
	for key, value := range totalsBySeries {
		seriesTotals = append(seriesTotals, seriesTotal{key: key, total: value})
	}
	sort.Slice(seriesTotals, func(left, right int) bool {
		if seriesTotals[left].total == seriesTotals[right].total {
			return seriesTotals[left].key < seriesTotals[right].key
		}
		return seriesTotals[left].total > seriesTotals[right].total
	})
	topKeys := map[string]bool{}
	series := make([]gin.H, 0)
	for index, item := range seriesTotals {
		key := item.key
		if index >= 5 {
			key = "other"
		}
		if topKeys[key] {
			continue
		}
		topKeys[key] = true
		name := names[item.key]
		if key == "other" {
			name = "Other"
		} else if name == "" {
			name = key
		}
		series = append(series, gin.H{"key": key, "name": name, "hint": nil, "deleted": false})
	}
	keySet := map[string]bool{}
	for _, item := range series {
		keySet[item["key"].(string)] = true
	}
	granularityMillis := granularityDuration.Milliseconds()
	offsetMillis := offset.Milliseconds()
	bucketStartMillis := func(value int64) int64 {
		shifted := value + offsetMillis
		return shifted - ((shifted%granularityMillis)+granularityMillis)%granularityMillis - offsetMillis
	}
	bucketsByStart := map[int64]map[string]int64{}
	for _, record := range records {
		key := record.key
		if !keySet[key] {
			key = "other"
		}
		start := bucketStartMillis(record.started)
		if bucketsByStart[start] == nil {
			bucketsByStart[start] = map[string]int64{}
		}
		bucketsByStart[start][key] += record.total
	}
	firstBucket := bucketStartMillis(from.UnixMilli())
	lastBucket := bucketStartMillis(to.UnixMilli())
	buckets := make([]gin.H, 0)
	for cursor := firstBucket; cursor <= lastBucket; cursor += granularityMillis {
		values := gin.H{}
		for _, item := range series {
			key := item["key"].(string)
			values[key] = strconv.FormatInt(bucketsByStart[cursor][key], 10)
		}
		buckets = append(buckets, gin.H{"start": time.UnixMilli(cursor).UTC().Format(time.RFC3339), "values": values})
	}
	limit := 24
	if granularity == "day" {
		limit = 366
	}
	for len(buckets) > limit {
		buckets = buckets[1:]
	}
	retentionDays := 30
	if value := intValue(s.gatewaySettings()["logRetentionDays"]); value > 0 {
		retentionDays = value
	}
	c.JSON(http.StatusOK, gin.H{
		"range": gin.H{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339Nano), "retentionDays": retentionDays},
		"summary": gin.H{
			"billableCharacters": nil, "knownBillableCharactersCount": "0", "inputAudioTokens": nil,
			"knownInputAudioTokensCount": "0", "outputAudioTokens": nil, "knownOutputAudioTokensCount": "0",
			"inputTextTokens": nil, "knownInputTextTokensCount": "0", "outputTextTokens": nil,
			"knownOutputTextTokensCount": "0", "inputAudioDurationBreakdown": []any{},
			"outputAudioDurationBreakdown": []any{}, "inputAudioDurationMs": nil,
			"knownInputAudioDurationMsCount": "0", "outputAudioDurationMs": nil,
			"knownOutputAudioDurationMsCount": "0", "inputCharacters": nil, "knownInputCharactersCount": "0",
			"requestCount": strconv.FormatInt(requests, 10), "inputTokens": strconv.FormatInt(input, 10),
			"outputTokens": strconv.FormatInt(output, 10), "totalTokens": strconv.FormatInt(total, 10),
			"cachedTokens": strconv.FormatInt(cached, 10),
		},
		"granularity": granularity, "series": series, "buckets": buckets,
	})
}

func (s *Server) consoleUsageAPIKeys(c *gin.Context, userID int64) {
	keyword := strings.TrimSpace(c.Query("keyword"))
	from, _ := time.Parse(time.RFC3339, c.Query("from"))
	to, _ := time.Parse(time.RFC3339, c.Query("to"))
	query := "SELECT id, name FROM api_keys WHERE user_id = ?"
	args := []any{userID}
	if keyword != "" {
		query += " AND (name LIKE ? OR prefix LIKE ? OR mask LIKE ?)"
		args = append(args, "%"+keyword+"%", "%"+keyword+"%", "%"+keyword+"%")
	}
	if !from.IsZero() && !to.IsZero() {
		query += " AND id IN (SELECT DISTINCT api_key_id FROM call_logs WHERE user_id = ? AND api_key_id IS NOT NULL AND started_at_ms BETWEEN ? AND ?)"
		args = append(args, userID, from.UnixMilli(), to.UnixMilli())
	}
	query += " ORDER BY id DESC LIMIT 100"
	rows, _ := s.store.Query(query, args...)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name string
			if rows.Scan(&id, &name) == nil {
				items = append(items, gin.H{"id": id, "name": name, "hint": nil, "deleted": false})
			}
		}
	}
	c.JSON(http.StatusOK, items)
}

func (s *Server) consoleTokenQuota(c *gin.Context, userID int64) {
	c.JSON(http.StatusOK, s.gateway.TokenQuotaForUser(userID))
}
