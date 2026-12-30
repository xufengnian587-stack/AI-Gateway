package httpserver

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

func defaultGatewaySettings() gin.H {
	return gin.H{
		"accessBaseURL":                           "",
		"protocolConversionEnabled":               false,
		"apiKeyRevealEnabled":                     false,
		"upstreamRetryEnabled":                    true,
		"trustedProxies":                          []string{},
		"sourceIpHeader":                          "",
		"allowedCidrs":                            []string{},
		"logRetentionDays":                        30,
		"maxConcurrency":                          30,
		"managementApiTokenConcurrency":           4,
		"managementApiGlobalConcurrency":          32,
		"queueSize":                               10,
		"queueTimeoutSeconds":                     3,
		"requestTimeoutSeconds":                   120,
		"streamIdleTimeoutSeconds":                120,
		"maxBodyMb":                               128,
		"upstreamProxy":                           gin.H{"url": "", "username": "", "credentialConfigured": false, "credentialMask": ""},
		"limits":                                  gin.H{"maxUsers": 10, "maxApiKeysPerUser": 10, "maxConcurrency": 30, "maxManagementApiTokenConcurrency": 5, "maxManagementApiGlobalConcurrency": 20},
		"effectiveMaxConcurrency":                 30,
		"effectiveManagementApiTokenConcurrency":  5,
		"effectiveManagementApiGlobalConcurrency": 20,
	}
}

func (s *Server) gatewaySettings() gin.H {
	settings := defaultGatewaySettings()
	if raw := s.setting("gateway.settings"); raw != "" {
		var stored map[string]any
		if json.Unmarshal([]byte(raw), &stored) == nil {
			for key, value := range stored {
				settings[key] = value
			}
		}
	}
	if raw := s.setting("log.call_retention_days"); raw != "" {
		var days int
		if json.Unmarshal([]byte(raw), &days) == nil {
			settings["logRetentionDays"] = days
		}
	}
	maxConcurrency := intValue(settings["maxConcurrency"])
	settings["effectiveMaxConcurrency"] = maxConcurrency
	return settings
}

func (s *Server) handleGatewaySettings(c *gin.Context) {
	if c.Request.Method == http.MethodGet {
		c.JSON(http.StatusOK, s.gatewaySettings())
		return
	}
	settings := s.gatewaySettings()
	var patch map[string]any
	if !bindJSON(c, &patch) {
		return
	}
	for key, value := range patch {
		switch key {
		case "limits", "configurationIssues", "effectiveMaxConcurrency",
			"effectiveManagementApiTokenConcurrency", "effectiveManagementApiGlobalConcurrency":
			continue
		case "upstreamProxy":
			incoming, _ := value.(map[string]any)
			proxy, _ := settings["upstreamProxy"].(map[string]any)
			if proxy == nil {
				proxy = map[string]any{}
			}
			if urlValue := strings.TrimSpace(stringValue(incoming["url"])); urlValue != "" {
				parsed, parseErr := url.Parse(urlValue)
				if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") || parsed.Host == "" {
					fail(c, http.StatusBadRequest, "invalid_upstream_proxy", "upstream proxy URL must use http, https, socks5 or socks5h")
					return
				}
			}
			proxy["url"] = stringValue(incoming["url"])
			proxy["username"] = stringValue(incoming["username"])
			password := stringValue(incoming["credential"])
			if password == "" {
				password = stringValue(incoming["password"])
			}
			if password != "" {
				ciphertext, encryptErr := s.vault.EncryptString(password)
				if encryptErr != nil {
					fail(c, http.StatusInternalServerError, "credential_encryption_failed", "could not encrypt upstream proxy credential")
					return
				}
				_ = s.setRawSetting("gateway.upstream_proxy_credential", ciphertext)
				proxy["credentialConfigured"] = true
				proxy["credentialMask"] = maskSecret(password)
			} else if boolValue(incoming["clearPassword"]) {
				_ = s.setRawSetting("gateway.upstream_proxy_credential", "")
				proxy["credentialConfigured"] = false
				proxy["credentialMask"] = ""
			}
			settings["upstreamProxy"] = proxy
		default:
			settings[key] = value
		}
	}
	if err := s.setSetting("gateway.settings", settings); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not save gateway settings")
		return
	}
	if days := intValue(settings["logRetentionDays"]); days > 0 {
		_ = s.setSetting("log.call_retention_days", days)
	}
	c.JSON(http.StatusOK, s.gatewaySettings())
}

func (s *Server) handleCallLogSettings(c *gin.Context) {
	settings := s.gatewaySettings()
	c.JSON(http.StatusOK, gin.H{"retentionDays": settings["logRetentionDays"]})
}

func (s *Server) handleSimpleSettings(c *gin.Context, key string) {
	defaults := map[string]any{}
	switch key {
	case "identity.session_settings":
		defaults = map[string]any{"idleTimeoutMinutes": 60}
	case "identity.mfa_settings":
		defaults = map[string]any{"policy": "optional", "enterpriseLoginMfa": true}
	case "system.task_settings":
		defaults = map[string]any{"recordRetentionDays": 30, "exportFileRetentionDays": 7}
	case "smart_routing.policy":
		defaults = map[string]any{
			"configured": false, "enabled": false, "routingMode": "local_vector", "autoModelName": "auto",
			"simpleModelGroupID": 0, "complexModelGroupID": 0, "routeThreshold": 0.72,
			"minimumConfidenceMargin": 0, "topK": 5, "runtimeEnabled": false, "runtimeError": "",
		}
	case "smart_routing.decision_service":
		defaults = map[string]any{
			"provider": "typesafe", "model": "jev-latest", "credentialConfigured": false,
			"typeSafeCredentialConfigured": false, "layaCredentialConfigured": false, "layaEndpoint": "",
			"targets": []any{}, "fallbackModelGroupID": 0,
			"status": gin.H{"configured": false, "available": false, "circuit": "closed", "lastSuccessAt": nil, "lastFailureAt": nil, "lastFailureCode": ""},
		}
	case "content_compliance.settings":
		defaults = map[string]any{
			"configured": false, "enabled": false, "semanticThreshold": 0.78,
			"keywordEnabled": true, "semanticEnabled": true, "modelModerationEnabled": false,
			"runtimeEnabled": false, "runtimeError": "",
		}
	case "content_compliance.model_moderation":
		defaults = map[string]any{
			"engine": "qwen3guard-gen", "inputEnabled": true, "outputEnabled": false,
			"accountID": 0, "accountModelID": 0, "policyGroupID": 0,
			"accountName": "", "modelName": "", "policyGroupName": "",
			"configured": false, "available": false, "runtimeError": "",
		}
	case "content_masking.settings":
		defaults = map[string]any{
			"replyRestore": false, "configured": false, "enabled": false, "runtimeEnabled": false,
			"builtInTypes": gin.H{"cnMobile": true, "cnResidentID": true, "email": true, "credential": true, "bankCard": false, "ipAddress": false},
			"runtimeError": "",
		}
	case "body_audit.settings":
		defaults = map[string]any{
			"enabled": false, "requestMaxKiB": 1024, "responseMaxKiB": 1024, "retentionDays": 30,
			"elasticsearch": gin.H{"endpoint": "", "authMode": "", "username": "", "credentialConfigured": false},
			"status": gin.H{
				"configured": false, "state": "unconfigured", "queueRecords": 0, "queueBytes": 0,
				"submitted": 0, "queueFullDrops": 0, "writeDrops": 0, "itemDrops": 0,
				"failureSince": nil, "lastSuccessAt": nil,
			},
		}
	case "vector_service.settings":
		defaults = map[string]any{
			"accountID": 0, "accountModelID": 0, "accountName": "", "modelName": "",
			"configured": false, "available": false, "runtimeError": "",
		}
	}
	if c.Request.Method == http.MethodGet {
		value := defaults
		if raw := s.setting(key); raw != "" {
			var stored map[string]any
			if json.Unmarshal([]byte(raw), &stored) == nil {
				for name, item := range stored {
					if _, allowed := value[name]; allowed || len(defaults) == 0 {
						value[name] = item
					}
				}
			}
		}
		s.decorateSimpleSettings(key, value)
		c.JSON(http.StatusOK, value)
		return
	}
	var payload map[string]any
	if !bindJSON(c, &payload) {
		return
	}
	current := defaults
	if raw := s.setting(key); raw != "" {
		_ = json.Unmarshal([]byte(raw), &current)
	}
	for name, value := range payload {
		current[name] = value
	}
	switch key {
	case "smart_routing.policy":
		current["configured"] = true
		runtimeEnabled := boolValue(current["enabled"])
		runtimeError := ""
		if runtimeEnabled {
			for _, field := range []string{"simpleModelGroupID", "complexModelGroupID"} {
				groupID := intValue(current[field])
				var count int
				_ = s.store.QueryRow("SELECT COUNT(*) FROM model_groups WHERE id = ?", groupID).Scan(&count)
				if groupID <= 0 || count == 0 {
					runtimeEnabled = false
					runtimeError = field + " does not reference an existing model group"
					break
				}
			}
		}
		current["runtimeEnabled"] = runtimeEnabled
		current["runtimeError"] = runtimeError
	case "content_compliance.settings":
		current["configured"] = true
		current["runtimeEnabled"] = boolValue(current["enabled"])
		current["runtimeError"] = ""
	case "content_masking.settings":
		current["configured"] = true
		current["runtimeEnabled"] = boolValue(current["enabled"])
		current["runtimeError"] = ""
	case "vector_service.settings":
		current["configured"] = intValue(current["accountID"]) > 0 && intValue(current["accountModelID"]) > 0
		current["available"] = boolValue(current["configured"])
		current["runtimeError"] = ""
	case "body_audit.settings":
		elasticsearch, _ := current["elasticsearch"].(map[string]any)
		current["configured"] = strings.TrimSpace(stringValue(elasticsearch["endpoint"])) != ""
	case "smart_routing.decision_service":
		provider := stringValue(current["provider"])
		configured := false
		switch provider {
		case "account_pool":
			configured = intValue(current["accountID"]) > 0 && intValue(current["accountModelID"]) > 0
		case "typesafe", "laya":
			configured = boolValue(current["credentialConfigured"]) || strings.TrimSpace(stringValue(current["credential"])) != ""
			current["credentialConfigured"] = configured
		}
		current["configured"] = configured
		current["status"] = gin.H{"configured": configured, "available": configured, "circuit": "closed",
			"lastSuccessAt": nil, "lastFailureAt": nil, "lastFailureCode": ""}
	}
	if err := s.setSetting(key, current); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not save settings")
		return
	}
	s.decorateSimpleSettings(key, current)
	c.JSON(http.StatusOK, current)
}

func (s *Server) decorateSimpleSettings(key string, value map[string]any) {
	switch key {
	case "vector_service.settings":
		accountID, modelID := int64(intValue(value["accountID"])), int64(intValue(value["accountModelID"]))
		value["accountName"] = s.lookupName("upstream_accounts", accountID)
		if modelID > 0 {
			var requestName, upstreamName string
			if s.store.QueryRow(`SELECT request_model_name, upstream_model_name FROM upstream_account_models
				WHERE id = ? AND account_id = ?`, modelID, accountID).Scan(&requestName, &upstreamName) == nil {
				value["modelName"] = requestName
				if upstreamName != requestName {
					value["modelName"] = requestName + " → " + upstreamName
				}
			}
		}
		configured, available, message := s.gateway.VectorServiceStatus()
		value["configured"], value["available"], value["runtimeError"] = configured, available, message
	case "content_compliance.model_moderation":
		accountID, modelID := int64(intValue(value["accountID"])), int64(intValue(value["accountModelID"]))
		groupID := int64(intValue(value["policyGroupID"]))
		value["accountName"] = s.lookupName("upstream_accounts", accountID)
		if modelID > 0 {
			var requestName, upstreamName string
			if s.store.QueryRow(`SELECT m.request_model_name, m.upstream_model_name FROM upstream_account_models m
				WHERE m.id = ? AND m.account_id = ?`, modelID, accountID).Scan(&requestName, &upstreamName) == nil {
				value["modelName"] = requestName
				if upstreamName != requestName {
					value["modelName"] = requestName + " → " + upstreamName
				}
			}
		}
		value["policyGroupName"] = s.lookupName("content_policy_groups", groupID)
		value["configured"] = accountID > 0 && modelID > 0
		if boolValue(value["configured"]) {
			available, message := s.gateway.ModelModerationAvailable()
			value["available"], value["runtimeError"] = available, message
		} else {
			value["available"], value["runtimeError"] = false, ""
		}
	}
}

func (s *Server) handleAdminBranding(c *gin.Context) {
	if s.currentLicenseEdition() != "enterprise" {
		if c.Request.Method == http.MethodGet {
			c.JSON(http.StatusOK, gin.H{"edition": "community", "canEdit": false, "settings": nil})
			return
		}
		var ignored map[string]any
		_ = bindJSON(c, &ignored)
		c.JSON(http.StatusOK, gin.H{"edition": "community", "canEdit": false, "settings": nil})
		return
	}
	load := func() map[string]any {
		settings := map[string]any{"displayName": "", "logoPng": nil, "iconPng": nil, "illustrationPng": nil}
		if raw := s.setting("system.branding"); raw != "" {
			var stored map[string]any
			if json.Unmarshal([]byte(raw), &stored) == nil {
				for _, key := range []string{"displayName", "logoPng", "iconPng", "illustrationPng"} {
					if value, ok := stored[key]; ok {
						settings[key] = value
					}
				}
			}
		}
		return settings
	}
	if c.Request.Method == http.MethodGet {
		c.JSON(http.StatusOK, gin.H{"edition": "enterprise", "canEdit": true, "settings": load()})
		return
	}
	var payload struct {
		DisplayName     string  `json:"displayName"`
		LogoPng         *string `json:"logoPng"`
		IconPng         *string `json:"iconPng"`
		IllustrationPng *string `json:"illustrationPng"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	payload.DisplayName = strings.TrimSpace(payload.DisplayName)
	if len([]rune(payload.DisplayName)) > 128 {
		fail(c, http.StatusBadRequest, "invalid_branding", "display name is too long")
		return
	}
	for field, value := range map[string]*string{"logoPng": payload.LogoPng, "iconPng": payload.IconPng, "illustrationPng": payload.IllustrationPng} {
		if value != nil {
			decoded, err := base64.StdEncoding.DecodeString(*value)
			if err != nil || len(decoded) < 8 || string(decoded[:8]) != "\x89PNG\r\n\x1a\n" {
				fail(c, http.StatusBadRequest, "invalid_branding", field+" must be a valid base64 PNG")
				return
			}
		}
	}
	current := map[string]any{"displayName": payload.DisplayName, "logoPng": payload.LogoPng, "iconPng": payload.IconPng,
		"illustrationPng": payload.IllustrationPng}
	if err := s.setSetting("system.branding", current); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not save branding")
		return
	}
	c.JSON(http.StatusOK, gin.H{"edition": "enterprise", "canEdit": true, "settings": load()})
}

func (s *Server) handleEnterpriseAuth(c *gin.Context) {
	s.enterpriseSourcesView(c)
}

func (s *Server) handleLogsAndOverviewAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/call-logs":
		s.listCallLogs(c)
		return true
	case "/api/v1/admin/call-logs/:id":
		s.callLogDetail(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/call-log-model-options", "/api/v1/admin/call-log-resource-options":
		s.callLogOptions(c)
		return true
	case "/api/v1/admin/call-log-exports", "/api/v1/admin/usage-statistics-exports":
		kind := "call_log_export"
		if c.FullPath() == "/api/v1/admin/usage-statistics-exports" {
			kind = "usage_statistics_export"
		}
		s.createExportTask(c, kind)
		return true
	case "/api/v1/admin/usage-statistics":
		s.usageStatisticsDetailed(c)
		return true
	case "/api/v1/admin/overview/runtime":
		s.overviewRuntime(c)
		return true
	case "/api/v1/admin/overview/active-users":
		s.overviewActiveUsers(c)
		return true
	case "/api/v1/admin/overview/token-trend":
		s.overviewTokenTrend(c)
		return true
	case "/api/v1/admin/overview/concurrency-trend":
		s.overviewConcurrencyTrend(c)
		return true
	}
	return false
}

func (s *Server) overviewTokenTrend(c *gin.Context) {
	now := time.Now().UTC()
	selectedRange := c.Query("range")
	if selectedRange == "" {
		selectedRange = "today"
	}
	granularity := "hour"
	from := now.Add(-24 * time.Hour)
	switch selectedRange {
	case "today":
		offsetMinutes, _ := strconv.Atoi(c.Query("timezoneOffsetMinutes"))
		local := now.Add(time.Duration(offsetMinutes) * time.Minute)
		startLocal := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
		from = startLocal.Add(-time.Duration(offsetMinutes) * time.Minute)
	case "24h":
		from = now.Add(-24 * time.Hour)
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
		granularity = "day"
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
		granularity = "day"
	}
	if value := c.Query("from"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			from = parsed.UTC()
		}
	}
	type bucket struct {
		start                       time.Time
		input, output, total, cache int64
	}
	step := time.Hour
	if granularity == "day" {
		step = 24 * time.Hour
	}
	bucketStart := from.Truncate(step)
	if granularity == "day" {
		bucketStart = time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)
	}
	buckets := make(map[int64]*bucket)
	currentBucket := now.UTC().Truncate(step)
	if granularity == "day" {
		currentBucket = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	}
	for cursor := bucketStart; !cursor.After(now); cursor = cursor.Add(step) {
		if selectedRange != "today" && !cursor.Before(currentBucket) {
			break
		}
		buckets[cursor.Unix()] = &bucket{start: cursor}
	}
	rows, _ := s.store.Query(`SELECT started_at_ms, COALESCE(input_tokens,0), COALESCE(output_tokens,0),
		COALESCE(total_tokens,0), COALESCE(cached_tokens,0), COALESCE(response_status,0), user_id, api_key_id
		FROM call_logs WHERE started_at_ms >= ?`, from.UnixMilli())
	var requests, successes, failed, input, output, total, cached int64
	activeUsers := map[int64]bool{}
	activeKeys := map[int64]bool{}
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var started, in, out, sum, cache, status, userID, apiKeyID int64
			if rows.Scan(&started, &in, &out, &sum, &cache, &status, &userID, &apiKeyID) != nil {
				continue
			}
			if userID > 0 {
				activeUsers[userID] = true
			}
			if apiKeyID > 0 {
				activeKeys[apiKeyID] = true
			}
			requests++
			if status >= 200 && status < 400 {
				successes++
			} else {
				failed++
			}
			input += in
			output += out
			total += sum
			cached += cache
			point := time.UnixMilli(started).UTC().Truncate(step)
			if granularity == "day" {
				point = time.Date(point.Year(), point.Month(), point.Day(), 0, 0, 0, 0, time.UTC)
			}
			if values := buckets[point.Unix()]; values != nil {
				values.input += in
				values.output += out
				values.total += sum
				values.cache += cache
			}
		}
	}
	failureRate := 0.0
	if requests > 0 {
		failureRate = float64(failed) / float64(requests)
	}
	bucketItems := make([]gin.H, 0, len(buckets))
	keys := make([]int64, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, key := range keys {
		value := buckets[key]
		bucketItems = append(bucketItems, gin.H{
			"start": value.start.Format(time.RFC3339), "inputTokens": strconv.FormatInt(value.input, 10),
			"outputTokens": strconv.FormatInt(value.output, 10), "totalTokens": strconv.FormatInt(value.total, 10),
			"cachedTokens": strconv.FormatInt(value.cache, 10),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"range": selectedRange, "granularity": granularity, "from": from.Format(time.RFC3339), "to": now.Format(time.RFC3339),
		"activeUsers": strconv.FormatInt(int64(len(activeUsers)), 10), "apiKeys": strconv.FormatInt(int64(len(activeKeys)), 10),
		"requests": gin.H{"total": strconv.FormatInt(requests, 10), "success": strconv.FormatInt(successes, 10),
			"failed": strconv.FormatInt(failed, 10), "failureRate": failureRate},
		"tokens": gin.H{"input": strconv.FormatInt(input, 10), "output": strconv.FormatInt(output, 10),
			"total": strconv.FormatInt(total, 10), "cached": strconv.FormatInt(cached, 10)},
		"buckets": bucketItems,
	})
}

func (s *Server) overviewConcurrencyTrend(c *gin.Context) {
	now := time.Now().UTC()
	selectedRange := c.Query("range")
	if selectedRange == "" {
		selectedRange = "today"
	}
	accountID, _ := strconv.ParseInt(c.Query("accountId"), 10, 64)
	stepSeconds := 60
	from := now.Add(-24 * time.Hour)
	switch selectedRange {
	case "today":
		offsetMinutes, _ := strconv.Atoi(c.Query("timezoneOffsetMinutes"))
		local := now.Add(time.Duration(offsetMinutes) * time.Minute)
		startLocal := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
		from = startLocal.Add(-time.Duration(offsetMinutes) * time.Minute)
	case "24h":
		from = now.Add(-24 * time.Hour)
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
		stepSeconds = 15 * 60
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
		stepSeconds = 60 * 60
	}
	if value := c.Query("from"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			from = parsed.UTC()
		}
	}
	stepMillis := int64(stepSeconds) * 1000
	count := int(toDuration(now, from).Milliseconds() / stepMillis)
	if count < 0 {
		count = 0
	}
	type bucketValue struct {
		peak, busy, observed float64
	}
	values := make([]bucketValue, count)
	rows, _ := s.store.Query(`SELECT minute_ms, peak, busy_seconds, observed_seconds
		FROM concurrency_minutes WHERE account_id = ? AND minute_ms >= ? AND minute_ms < ? ORDER BY minute_ms`,
		accountID, from.UnixMilli()-60000, now.UnixMilli())
	if rows != nil {
		for rows.Next() {
			var minute, peak int64
			var busy, observed float64
			if rows.Scan(&minute, &peak, &busy, &observed) != nil {
				continue
			}
			index := int((minute - from.UnixMilli()) / stepMillis)
			if index < 0 || index >= len(values) {
				continue
			}
			if float64(peak) > values[index].peak {
				values[index].peak = float64(peak)
			}
			values[index].busy += busy
			values[index].observed += observed
		}
		_ = rows.Close()
	}
	currentMinute := now.Truncate(time.Minute)
	currentIndex := int((currentMinute.UnixMilli() - from.UnixMilli()) / stepMillis)
	if currentIndex >= 0 && currentIndex < len(values) {
		snapshot := s.gateway.RuntimeSnapshot()
		if current := float64(snapshot.AccountCurrent[accountID]); current > 0 {
			if current > values[currentIndex].peak {
				values[currentIndex].peak = current
			}
			observed := now.Sub(currentMinute).Seconds()
			if observed > values[currentIndex].observed {
				values[currentIndex].observed = observed
			}
			values[currentIndex].busy = current * observed
		}
	}
	buckets := make([]gin.H, 0, len(values))
	for index, value := range values {
		start := from.Add(time.Duration(index*stepSeconds) * time.Second)
		observed := value.observed
		if observed > float64(stepSeconds) {
			observed = float64(stepSeconds)
		}
		var peak any
		var average any
		if observed > 0 && value.peak > 0 {
			peak = value.peak
			avg := value.busy / observed
			if avg > value.peak {
				avg = value.peak
			}
			if avg < 0 {
				avg = 0
			}
			average = avg
		} else {
			observed = 0
		}
		buckets = append(buckets, gin.H{"start": start.Format(time.RFC3339), "peak": peak,
			"average": average, "observedSeconds": observed})
	}
	c.JSON(http.StatusOK, gin.H{
		"range": selectedRange, "accountId": accountID, "from": from.Format(time.RFC3339),
		"to": now.Format(time.RFC3339), "stepSeconds": stepSeconds, "buckets": buckets,
	})
}

func toDuration(to, from time.Time) time.Duration {
	return to.Sub(from)
}

func (s *Server) overviewRuntime(c *gin.Context) {
	settings := s.gatewaySettings()
	snapshot := s.gateway.RuntimeSnapshot()
	rows, _ := s.store.Query(`SELECT id, name, provider, priority, health_status, max_concurrency
		FROM upstream_accounts WHERE enabled = 1 ORDER BY priority, id LIMIT 15`)
	accounts := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name, provider, health string
			var priority, limit int
			if rows.Scan(&id, &name, &provider, &priority, &health, &limit) == nil {
				effectiveLimit := limit
				if effectiveLimit <= 0 {
					effectiveLimit = intValue(settings["maxConcurrency"])
				}
				accounts = append(accounts, gin.H{"id": id, "name": name, "provider": provider, "priority": priority,
					"healthStatus": health, "current": snapshot.AccountCurrent[id], "limit": effectiveLimit})
			}
		}
	}
	groups, _ := s.store.Query("SELECT id, name, max_concurrency FROM user_groups WHERE enabled = 1 ORDER BY id LIMIT 5")
	userGroups := make([]any, 0)
	if groups != nil {
		defer groups.Close()
		for groups.Next() {
			var id int64
			var name string
			var limit int
			if groups.Scan(&id, &name, &limit) == nil {
				effectiveLimit := limit
				if effectiveLimit <= 0 {
					effectiveLimit = intValue(settings["maxConcurrency"])
				}
				userGroups = append(userGroups, gin.H{"id": id, "name": name, "current": snapshot.GroupCurrent[id], "limit": effectiveLimit})
			}
		}
	}
	limit := intValue(settings["maxConcurrency"])
	c.JSON(http.StatusOK, gin.H{
		"gateway": gin.H{"activeUsers": len(snapshot.ActiveEntries), "streamingRequests": snapshot.Streaming,
			"concurrency": gin.H{"current": snapshot.CurrentRequests, "limit": limit},
			"waitQueue":   gin.H{"current": snapshot.Waiting, "limit": intValue(settings["queueSize"])}},
		"accounts": accounts, "userGroups": userGroups,
	})
}

func (s *Server) overviewActiveUsers(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	filterGroup := int64(0)
	if value := strings.TrimSpace(c.Query("userGroupId")); value != "" {
		filterGroup, _ = strconv.ParseInt(value, 10, 64)
	}
	snapshot := s.gateway.RuntimeSnapshot()
	entries := make([]gateway.ActiveUser, 0)
	currentRequests := 0
	for _, entry := range snapshot.ActiveEntries {
		if filterGroup > 0 && entry.GroupID != filterGroup {
			continue
		}
		if entry.Current <= 0 || len(entry.Models) == 0 {
			continue
		}
		entries = append(entries, entry)
		currentRequests += entry.Current
	}
	sort.Slice(entries, func(left, right int) bool { return entries[left].UserID < entries[right].UserID })
	total := len(entries)
	start, end := offset, offset+pageSize
	if start > len(entries) {
		start = len(entries)
	}
	if end > len(entries) {
		end = len(entries)
	}
	items := make([]any, 0, end-start)
	for _, entry := range entries[start:end] {
		var username string
		var name sql.NullString
		_ = s.store.QueryRow("SELECT username FROM users WHERE id = ?", entry.UserID).Scan(&username)
		var group any
		if s.store.QueryRow("SELECT id, name FROM user_groups WHERE id = ?", entry.GroupID).Scan(new(int64), &name) == nil {
			group = gin.H{"id": entry.GroupID, "name": name.String}
		}
		modelNames := make([]string, 0, len(entry.Models))
		for model := range entry.Models {
			modelNames = append(modelNames, model)
		}
		sort.Strings(modelNames)
		models := make([]gin.H, 0, len(modelNames))
		for _, model := range modelNames {
			models = append(models, gin.H{"name": model, "current": entry.Models[model]})
		}
		var usernameValue any
		if username != "" {
			usernameValue = username
		}
		items = append(items, gin.H{"userId": entry.UserID, "username": usernameValue, "userGroup": group,
			"current": entry.Current, "modelCount": len(models), "models": models})
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "currentRequests": currentRequests,
		"page": page, "pageSize": pageSize})
}

func (s *Server) listCallLogs(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where, args, order, ok := s.callLogListFilter(c, 0)
	if !ok {
		return
	}
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM call_logs WHERE "+where, args...).Scan(&total)
	rows, err := s.store.Query(`SELECT id, request_id, started_at_ms, COALESCE(source_ip, ''), COALESCE(client_protocol,1), COALESCE(request_model, ''),
		COALESCE(provider, ''), COALESCE(account_type, ''), COALESCE(upstream_account_id, 0), COALESCE(upstream_model, ''),
		COALESCE(response_status, 0), result_kind, COALESCE(upstream_status, 0), stream, attempt_count, duration_ms,
		upstream_ms, COALESCE(first_byte_ms, 0), COALESCE(input_tokens, 0), COALESCE(output_tokens, 0),
		COALESCE(total_tokens, 0), COALESCE(cached_tokens, 0), error_code, user_id, api_key_id, user_group_id
		FROM call_logs WHERE `+where+order+` LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not list call logs")
		return
	}
	defer rows.Close()
	items := make([]any, 0)
	for rows.Next() {
		var id, started, accountID, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte int64
		var input, output, totalTokens, cached, userID, apiKeyID, groupID int64
		var requestID []byte
		var sourceIP, requestModel, provider, accountType, upstreamModel, errorCode string
		var clientProtocol int64
		if rows.Scan(&id, &requestID, &started, &sourceIP, &clientProtocol, &requestModel, &provider, &accountType, &accountID, &upstreamModel,
			&responseStatus, &resultKind, &upstreamStatus, &stream, &attempts, &duration, &upstreamMS, &firstByte,
			&input, &output, &totalTokens, &cached, &errorCode, &userID, &apiKeyID, &groupID) == nil {
			item := s.callLogItem(id, requestID, started, sourceIP, requestModel, provider, accountType, accountID,
				upstreamModel, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte,
				input, output, totalTokens, cached, errorCode, userID, apiKeyID, groupID)
			item["clientProtocol"] = callLogProtocolName(int(clientProtocol))
			items = append(items, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) callLogItem(id int64, requestID []byte, started int64, sourceIP, requestModel, provider, accountType string, accountID int64,
	upstreamModel string, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte,
	input, output, totalTokens, cached int64, errorCode string, userID, apiKeyID, groupID int64) gin.H {
	requestIDText := hex.EncodeToString(requestID)
	if requestIDText == "" {
		requestIDText = strings.TrimSpace(string(requestID))
	}
	var apiKey any
	if apiKeyID > 0 {
		apiKey = gin.H{"id": apiKeyID, "name": s.lookupNameColumn("api_keys", apiKeyID, "name"), "deleted": false}
	}
	var upstreamAccount any
	if accountID > 0 {
		upstreamAccount = gin.H{"id": accountID, "name": s.lookupNameColumn("upstream_accounts", accountID, "name"), "deleted": false}
	}
	resultName := "success"
	if resultKind != 0 {
		switch {
		case responseStatus >= 400 && responseStatus < 500:
			resultName = "clientError"
		case responseStatus >= 500:
			resultName = "upstreamError"
		default:
			resultName = "gatewayError"
		}
	}
	return gin.H{
		"id": id, "requestId": requestIDText, "startedAtMs": started, "sourceIp": sourceIP, "clientName": nil,
		"user": gin.H{"id": userID, "name": s.lookupNameColumn("users", userID, "username"), "deleted": false}, "apiKey": apiKey,
		"userGroup": gin.H{"id": groupID, "name": s.lookupNameColumn("user_groups", groupID, "name"), "deleted": false}, "modelGroup": nil,
		"upstreamAccount": upstreamAccount, "clientProtocol": "openaiChatCompletions",
		"requestModel": requestModel, "provider": provider, "accountType": accountType, "upstreamModel": upstreamModel,
		"resultKind": resultName, "responseStatus": responseStatus, "upstreamStatus": upstreamStatus, "stream": stream != 0,
		"attemptCount": attempts, "durationMs": duration, "upstreamMs": upstreamMS, "firstByteMs": firstByte,
		"inputTokens": input, "outputTokens": output, "totalTokens": totalTokens, "cachedTokens": cached,
		"errorCode": errorCode, "queueMs": 0, "inputAudioDurationMs": nil, "outputAudioDurationMs": nil,
		"inputCharacters": nil, "inputAudioDurationBasis": nil, "outputAudioDurationBasis": nil,
		"billableCharacters": nil, "inputAudioTokens": nil, "outputAudioTokens": nil, "inputTextTokens": nil,
		"outputTextTokens": nil, "voice": "", "audioFormat": "", "candidateCount": nil, "returnedCount": nil, "searchUnits": nil,
	}
}

func (s *Server) callLogDetail(c *gin.Context, id int64) {
	var requestID []byte
	var started, userID, apiKeyID, groupID, resultKind, responseStatus, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte, input, output, totalTokens, cached int64
	var sourceIP, requestModel, provider, accountType, upstreamModel, errorCode, errorDetail string
	var clientProtocol int64
	var accountID sql.NullInt64
	err := s.store.QueryRow(`SELECT request_id, started_at_ms, COALESCE(source_ip,''), user_id, api_key_id, user_group_id,
		COALESCE(model_group_id,0), client_protocol, COALESCE(request_model,''), COALESCE(provider,''), COALESCE(account_type,''),
		upstream_account_id, COALESCE(upstream_protocol,0), COALESCE(upstream_model,''), COALESCE(response_status,0), result_kind,
		COALESCE(upstream_status,0), stream, attempt_count, duration_ms, upstream_ms, COALESCE(first_byte_ms,0),
		COALESCE(error_code,''), COALESCE(error_detail,''), COALESCE(input_tokens,0), COALESCE(output_tokens,0),
		COALESCE(total_tokens,0), COALESCE(cached_tokens,0) FROM call_logs WHERE id = ?`, id).
		Scan(&requestID, &started, &sourceIP, &userID, &apiKeyID, &groupID, new(int64), &clientProtocol, &requestModel, &provider,
			&accountType, &accountID, new(int), &upstreamModel, &responseStatus, &resultKind, &upstreamStatus, &stream,
			&attempts, &duration, &upstreamMS, &firstByte, &errorCode, &errorDetail, &input, &output, &totalTokens, &cached)
	if err != nil {
		fail(c, http.StatusNotFound, "call_log_not_found", "call log not found")
		return
	}
	item := s.callLogItem(id, requestID, started, sourceIP, requestModel, provider, accountType, accountID.Int64,
		upstreamModel, responseStatus, resultKind, upstreamStatus, stream, attempts, duration, upstreamMS, firstByte,
		input, output, totalTokens, cached, errorCode, userID, apiKeyID, groupID)
	item["errorDetail"] = errorDetail
	item["clientProtocol"] = callLogProtocolName(int(clientProtocol))
	item["userAgent"] = nil
	item["upstreamProtocol"] = nil
	item["usageSource"] = "upstream"
	item["attempts"] = s.callLogAttempts(id)
	item["inputMasking"] = gin.H{"applied": false, "rules": []any{}, "replacements": []any{}}
	c.JSON(http.StatusOK, item)
}

func (s *Server) callLogAttempts(callID int64) []gin.H {
	rows, _ := s.store.Query(`SELECT sequence, provider, account_type, upstream_account_id, upstream_protocol,
		upstream_model, COALESCE(upstream_status,0), COALESCE(error_code,''), COALESCE(error_detail,''), duration_ms,
		COALESCE(upstream_account_key_id,0) FROM call_log_attempts WHERE call_log_id = ? ORDER BY sequence`, callID)
	raw := make([]gin.H, 0)
	if rows != nil {
		for rows.Next() {
			var sequence, accountID, protocol, status, duration, keyID int64
			var provider, accountType, upstreamModel, errorCode, errorDetail string
			if rows.Scan(&sequence, &provider, &accountType, &accountID, &protocol, &upstreamModel, &status,
				&errorCode, &errorDetail, &duration, &keyID) != nil {
				continue
			}
			attempt := gin.H{
				"sequence": sequence, "provider": provider, "accountType": accountType,
				"upstreamAccount": gin.H{"id": accountID, "name": s.lookupName("upstream_accounts", accountID),
					"deleted": s.lookupName("upstream_accounts", accountID) == ""},
				"endpoint": "", "upstreamProtocol": callLogProtocolName(int(protocol)), "upstreamModel": upstreamModel,
				"upstreamStatus": status, "errorCode": errorCode, "errorDetail": errorDetail,
				"durationMs": duration, "final": false,
			}
			if keyID > 0 {
				var mask string
				if s.store.QueryRow("SELECT credential_mask FROM upstream_account_keys WHERE id = ?", keyID).Scan(&mask) == nil {
					attempt["upstreamKey"] = gin.H{"id": keyID, "mask": mask, "deleted": false}
				}
			}
			raw = append(raw, attempt)
		}
		_ = rows.Close()
	}
	if len(raw) > 0 {
		raw[len(raw)-1]["final"] = true
	}
	return raw
}

func (s *Server) callLogOptions(c *gin.Context) {
	keyword := strings.TrimSpace(c.Query("keyword"))
	if c.FullPath() == "/api/v1/admin/call-log-model-options" {
		requestModels := s.distinctCallLogModels("request_model", keyword)
		upstreamModels := s.distinctCallLogModels("upstream_model", keyword)
		c.JSON(http.StatusOK, gin.H{"requestModels": requestModels, "upstreamModels": upstreamModels, "hasMore": false})
		return
	}
	resourceType := strings.ToLower(strings.TrimSpace(firstNonEmptyString(c.Query("type"), c.Query("resource"), "user")))
	table, column, idColumn := "users", "username", "id"
	switch resourceType {
	case "apikey", "api-key", "api_key", "api-keys", "api_keys":
		table, column = "api_keys", "name"
	case "usergroup", "user-group", "user_group", "user-groups", "user_groups":
		table, column = "user_groups", "name"
	case "modelgroup", "model-group", "model_group", "model-groups", "model_groups":
		table, column = "model_groups", "name"
	case "upstreamaccount", "upstream-account", "upstream_account", "upstream-accounts", "upstream_accounts":
		table, column = "upstream_accounts", "name"
	case "user", "users":
	default:
		table, column = "users", "username"
	}
	query := "SELECT " + idColumn + ", " + column + " FROM " + table
	args := []any{}
	if keyword != "" {
		query += " WHERE " + column + " LIKE ?"
		args = append(args, "%"+keyword+"%")
	}
	query += " ORDER BY " + idColumn + " DESC LIMIT 101"
	rows, _ := s.store.Query(query, args...)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name string
			if rows.Scan(&id, &name) == nil {
				items = append(items, gin.H{"id": id, "name": name, "deleted": false})
			}
		}
	}
	hasMore := len(items) > 100
	if hasMore {
		items = items[:100]
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "hasMore": hasMore})
}

func (s *Server) distinctCallLogModels(column, keyword string) []string {
	query := "SELECT DISTINCT " + column + " FROM call_logs WHERE " + column + " IS NOT NULL AND " + column + " <> ''"
	args := []any{}
	if keyword != "" {
		query += " AND " + column + " LIKE ?"
		args = append(args, "%"+keyword+"%")
	}
	query += " ORDER BY " + column + " LIMIT 100"
	rows, _ := s.store.Query(query, args...)
	items := make([]string, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var value string
			if rows.Scan(&value) == nil {
				items = append(items, value)
			}
		}
	}
	return items
}

func (s *Server) usageStatistics(c *gin.Context) {
	var requests, input, output, total int64
	_ = s.store.QueryRow(`SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(total_tokens),0) FROM call_logs`).Scan(&requests, &input, &output, &total)
	var inputValue, outputValue, totalValue any
	if requests > 0 {
		inputValue = strconv.FormatInt(input, 10)
		outputValue = strconv.FormatInt(output, 10)
		totalValue = strconv.FormatInt(total, 10)
	}
	now := time.Now().UTC()
	from := now.Add(-30 * 24 * time.Hour)
	if value := c.Query("from"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			from = parsed.UTC()
		}
	}
	to := now
	if value := c.Query("to"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			to = parsed.UTC()
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"clients": []any{},
		"range":   gin.H{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339Nano), "retentionDays": 30},
		"summary": gin.H{
			"billableCharacters": nil, "knownBillableCharactersCount": "0",
			"inputAudioTokens": nil, "knownInputAudioTokensCount": "0",
			"outputAudioTokens": nil, "knownOutputAudioTokensCount": "0",
			"inputTextTokens": nil, "knownInputTextTokensCount": "0",
			"outputTextTokens": nil, "knownOutputTextTokensCount": "0",
			"inputAudioDurationBreakdown": []any{}, "outputAudioDurationBreakdown": []any{},
			"searchUnits": nil, "knownTokenRequestCount": strconv.FormatInt(requests, 10),
			"missingTokenRequestCount": "0", "requestCount": strconv.FormatInt(requests, 10),
			"inputTokens": inputValue, "outputTokens": outputValue, "totalTokens": totalValue, "cachedTokens": "0",
			"inputAudioDurationMs": nil, "knownInputAudioDurationMsCount": "0",
			"outputAudioDurationMs": nil, "knownOutputAudioDurationMsCount": "0",
			"inputCharacters": nil, "knownInputCharactersCount": "0",
		},
		"providers": []any{}, "models": []any{}, "modelGroups": []any{}, "upstreamAccounts": []any{},
		"userGroups": []any{}, "users": []any{},
	})
}

func (s *Server) createExportTask(c *gin.Context, kind string) {
	now := nowRFC3339()
	parameters := map[string]any{}
	_ = json.NewDecoder(c.Request.Body).Decode(&parameters)
	parametersRaw, _ := json.Marshal(parameters)
	total := int64(0)
	if kind == "call_log_export" {
		_ = s.store.QueryRow("SELECT COUNT(*) FROM call_logs").Scan(&total)
	} else {
		_ = s.store.QueryRow("SELECT COUNT(*) FROM call_logs").Scan(&total)
	}
	result, _ := s.store.Exec(`INSERT INTO task_records
		(type, trigger, status, created_at, started_at, finished_at, processed, total, unit, error_code, parameters, result, expires_at, artifact_expires_at)
		VALUES (?, 'manual', 'completed', ?, ?, ?, ?, ?, 'records', '', ?, '{}', ?, ?)`,
		kind, now, now, now, total, total, string(parametersRaw), time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339Nano),
		time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339Nano))
	id, _ := result.LastInsertId()
	view, _ := s.taskView(id)
	c.JSON(http.StatusAccepted, view)
}
