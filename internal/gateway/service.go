package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

type Service struct {
	cfg                     config.Config
	store                   *persistence.Store
	vault                   *auth.Vault
	client                  *http.Client
	logger                  *slog.Logger
	inflight                atomic.Int64
	queued                  atomic.Int64
	limitMu                 sync.Mutex
	dimensionCounts         map[string]int
	accountActive           map[int64]int
	accountPeaks            map[int64]int
	settingsOverride        map[string]any
	bodyAuditSubmitted      atomic.Int64
	bodyAuditWriteDrops     atomic.Int64
	bodyAuditQueueFullDrops atomic.Int64
	bodyAuditFailureSince   atomic.Int64
	bodyAuditLastSuccess    atomic.Int64
	activityMu              sync.Mutex
	activeModels            map[int64]map[string]int
	activeGroups            map[int64]int64
	groupActivity           map[int64]int
	activeStreaming         atomic.Int64
}

type caller struct {
	UserID      int64
	UserGroupID int64
	APIKeyID    int64
	Direct      bool
	SourceIP    string
}

type candidate struct {
	AccountModelID    int64
	AccountID         int64
	RequestModel      string
	UpstreamModel     string
	Protocol          string
	Provider          string
	AccountType       string
	BaseURL           string
	Priority          int
	Enabled           bool
	MaxConcurrency    int
	PerKeyConcurrency int
	UseGatewayProxy   bool
}

func New(cfg config.Config, store *persistence.Store, vault *auth.Vault, logger *slog.Logger) *Service {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = cfg.Upstream.HTTP2
	return &Service{
		cfg: cfg, store: store, vault: vault, logger: logger,
		client: &http.Client{Transport: transport},
	}
}

func (s *Service) Handle(c *gin.Context) {
	route := c.FullPath()
	if route == "/v1/models" {
		s.listModels(c)
		return
	}
	if route == "/v1/realtime" {
		s.handleRealtime(c)
		return
	}
	userID, apiKeyID, groupID, ok := s.authenticateAPIKey(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"message": "invalid API key", "type": "authentication_error", "code": "invalid_api_key"}})
		return
	}
	logicalRoute := route
	if route == "/rerank" {
		logicalRoute = "/v1/rerank"
	}
	s.serve(c, caller{UserID: userID, APIKeyID: apiKeyID, UserGroupID: groupID, SourceIP: c.ClientIP()}, logicalRoute)
}

func (s *Service) ServePlayground(c *gin.Context, userID, apiKeyID int64) {
	route := c.FullPath()
	logical := "/v1/chat/completions"
	switch {
	case strings.HasSuffix(route, "/responses"):
		logical = "/v1/responses"
	case strings.HasSuffix(route, "/messages"):
		logical = "/v1/messages"
	case strings.HasSuffix(route, "/images/generations"):
		logical = "/v1/images/generations"
	case strings.HasSuffix(route, "/images/edits"):
		logical = "/v1/images/edits"
	case strings.HasSuffix(route, "/audio/transcriptions"):
		logical = "/v1/audio/transcriptions"
	case strings.HasSuffix(route, "/audio/speech"):
		logical = "/v1/audio/speech"
	}
	groupID := int64(0)
	_ = s.store.QueryRow("SELECT user_group_id FROM users WHERE id = ?", userID).Scan(&groupID)
	s.serve(c, caller{UserID: userID, APIKeyID: apiKeyID, UserGroupID: groupID, Direct: true, SourceIP: c.ClientIP()}, logical)
}

func (s *Service) authenticateAPIKey(c *gin.Context) (userID, apiKeyID, groupID int64, ok bool) {
	token := strings.TrimSpace(c.GetHeader("x-api-key"))
	if token == "" {
		header := strings.TrimSpace(c.GetHeader("Authorization"))
		if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
			token = strings.TrimSpace(header[7:])
		}
	}
	if token == "" {
		return 0, 0, 0, false
	}
	err := s.store.QueryRow(`SELECT k.id, k.user_id, u.user_group_id
		FROM api_keys k JOIN users u ON u.id = k.user_id
		WHERE k.key_hash = ? AND k.disabled = 0 AND u.disabled = 0`, persistence.HashToken(token)).
		Scan(&apiKeyID, &userID, &groupID)
	if err != nil {
		return 0, 0, 0, false
	}
	_, _ = s.store.Exec("UPDATE api_keys SET last_used_at = ? WHERE id = ?", time.Now().UTC().Format(time.RFC3339Nano), apiKeyID)
	return userID, apiKeyID, groupID, true
}

func (s *Service) listModels(c *gin.Context) {
	userID, _, groupID, ok := s.authenticateAPIKey(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"message": "invalid API key", "type": "authentication_error", "code": "invalid_api_key"}})
		return
	}
	_ = userID
	rows, err := s.store.Query(`SELECT DISTINCT request_model_name FROM request_model_definitions
		WHERE external_enabled = 1 ORDER BY request_model_name`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "could not list models", "type": "server_error"}})
		return
	}
	defer rows.Close()
	data := make([]gin.H, 0)
	created := time.Now().Unix()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil && s.modelAllowedForGroup(groupID, name, false) {
			data = append(data, gin.H{"id": name, "object": "model", "created": created, "owned_by": "ai-gateway"})
		}
	}
	if policy, ok := s.loadSmartRoutingPolicy(); ok && policy.Enabled && policy.AutoModelName != "" &&
		s.modelAllowedForGroup(groupID, policy.AutoModelName, false) {
		found := false
		for _, item := range data {
			if item["id"] == policy.AutoModelName {
				found = true
				break
			}
		}
		if !found {
			data = append(data, gin.H{"id": policy.AutoModelName, "object": "model", "created": created, "owned_by": "ai-gateway"})
		}
	}
	c.JSON(http.StatusOK, gin.H{"object": "list", "data": data})
}

func (s *Service) serve(c *gin.Context, who caller, logicalRoute string) {
	started := time.Now()
	requestID := newRequestID()
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, s.maxBodyBytes()))
	if err != nil {
		s.writeError(c, http.StatusBadRequest, "invalid_request", "could not read request body")
		return
	}
	model, payload := extractModel(body, c.Request.Header.Get("Content-Type"))
	if model == "" && logicalRoute != "/v1/decisions" {
		s.writeError(c, http.StatusBadRequest, "model_required", "request body must contain model")
		return
	}
	if payload != nil {
		decision := s.applySmartRouting(requestID, model, payload)
		if decision.Model != "" && decision.Model != model {
			model = decision.Model
			c.Header("X-AI-Gateway-Route", decision.Label)
			c.Header("X-AI-Gateway-Route-Source", decision.Source)
		}
	}
	if !s.modelAllowedForGroup(who.UserGroupID, model, who.Direct) {
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusForbidden, 0, 0, 0, 1, "model_access_denied", "model is not authorized for this user group", jsonBool(payload, "stream"), nil)
		s.writeError(c, http.StatusForbidden, "model_access_denied", "model is not authorized for this user group")
		return
	}
	stream := jsonBool(payload, "stream")
	releaseActivity := s.trackActive(who.UserID, who.UserGroupID, model, stream)
	defer releaseActivity()
	settings := s.gatewaySettings()
	retryEnabled := true
	if value, present := settings["upstreamRetryEnabled"]; present {
		if flag, ok := value.(bool); ok {
			retryEnabled = flag
		}
	}
	who.SourceIP = requestSourceIP(c, settings)
	if !sourceAllowed(settings, who.SourceIP) {
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusForbidden, 0, 0, 0, 1, "source_ip_denied", "source IP is not allowed", stream, nil)
		s.writeError(c, http.StatusForbidden, "source_ip_denied", "source IP is not allowed")
		return
	}
	if limit := intValueDefault(settings["maxConcurrency"], 30); limit > 0 {
		if !s.acquireGlobalRequest(limit, intValueDefault(settings["queueSize"], 0), intValueDefault(settings["queueTimeoutSeconds"], 3)) {
			s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusTooManyRequests, 0, 0, 0, 1, "concurrency_limit_exceeded", "gateway concurrency limit exceeded", stream, nil)
			s.writeError(c, http.StatusTooManyRequests, "concurrency_limit_exceeded", "gateway concurrency limit exceeded")
			return
		}
		defer s.inflight.Add(-1)
	}
	requestLimits := s.requestLimits(who)
	if len(requestLimits) > 0 && !s.acquireDimensions(requestLimits) {
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusTooManyRequests, 0, 0, 0, 1, "user_concurrency_limit_exceeded", "user group concurrency limit exceeded", stream, nil)
		s.writeError(c, http.StatusTooManyRequests, "user_concurrency_limit_exceeded", "user group concurrency limit exceeded")
		return
	}
	if len(requestLimits) > 0 {
		defer s.releaseDimensions(requestLimits)
	}
	if available, used, quota := s.quotaAvailable(who); !available {
		usedText, quotaText := quotaNumbers(used, quota)
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusTooManyRequests, 0, 0, 0, 1, "token_quota_exceeded", "user token quota has been exceeded", stream, nil)
		s.writeError(c, http.StatusTooManyRequests, "token_quota_exceeded", "token quota exceeded ("+usedText+"/"+quotaText+")")
		return
	}
	inputCompliance := s.checkCompliance(payloadText(payload), false)
	if inputCompliance.Action == "drop_history" && payload != nil {
		for attempt := 0; attempt < 16; attempt++ {
			if !dropOldestMessage(payload) {
				break
			}
			next := s.checkCompliance(payloadText(payload), false)
			if next.Action != "drop_history" {
				inputCompliance.Blocked = next.Blocked
				inputCompliance.Findings = append(inputCompliance.Findings, next.Findings...)
				break
			}
		}
	}
	if inputCompliance.Blocked {
		s.recordComplianceAudit(requestID, model, logicalRoute, who, http.StatusForbidden, inputCompliance)
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusForbidden, 0, 0, 0, 1, "content_blocked", "request blocked by content compliance policy", stream, nil)
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{"message": "request blocked by content compliance policy", "type": "invalid_request_error", "code": "content_blocked"}})
		return
	}
	if len(inputCompliance.Findings) > 0 {
		s.recordComplianceAudit(requestID, model, logicalRoute, who, http.StatusOK, inputCompliance)
	}
	maskCount, maskingFindings, restoreValues := s.applyMaskingPayload(payload)
	candidates, err := s.resolveCandidates(model, who.Direct)
	if err != nil || len(candidates) == 0 {
		s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusNotFound, 0, 0, 0, 1, "model_not_found", "no enabled upstream deployment for model", false, nil)
		s.writeError(c, http.StatusNotFound, "model_not_found", "no enabled upstream deployment for model "+model)
		return
	}
	timeout := time.Duration(intValueDefault(settings["requestTimeoutSeconds"], 120)) * time.Second
	idleTimeout := time.Duration(intValueDefault(settings["streamIdleTimeoutSeconds"], 120)) * time.Second
	var ctx context.Context
	var cancel context.CancelFunc
	if stream {
		ctx, cancel = context.WithCancel(c.Request.Context())
	} else {
		ctx, cancel = context.WithTimeout(c.Request.Context(), timeout)
	}
	defer cancel()

	var lastErr string
	var attempts int
	pendingAttempts := make([]func(), 0, 4)
	for index, item := range candidates {
		if index >= 4 {
			break
		}
		attempts++
		credential, keyID, credentialErr := s.credentialFor(item.AccountID)
		if credentialErr != nil {
			lastErr = credentialErr.Error()
			continue
		}
		upstreamBody, upstreamPath, converted := s.prepareUpstreamRequest(logicalRoute, item, body, payload, c.Request.Header.Get("Content-Type"))
		configuredRoute, configuredAuth := s.upstreamProtocolConfig(item, logicalRoute, converted)
		if configuredRoute != "" {
			upstreamPath = normalizeUpstreamRoute(configuredRoute)
		}
		targetURL, urlErr := endpointURL(item, upstreamPath)
		if urlErr != nil {
			lastErr = urlErr.Error()
			continue
		}
		requestContext := ctx
		var attemptCancel context.CancelFunc = func() {}
		var dialTimer *time.Timer
		if stream {
			requestContext, attemptCancel = context.WithCancel(ctx)
			dialTimer = time.AfterFunc(timeout, attemptCancel)
		}
		request, requestErr := http.NewRequestWithContext(requestContext, c.Request.Method, targetURL, bytes.NewReader(upstreamBody))
		if requestErr != nil {
			if dialTimer != nil {
				dialTimer.Stop()
				attemptCancel()
			}
			lastErr = requestErr.Error()
			continue
		}
		s.copyRequestHeaders(c.Request.Header, request.Header)
		request.Header.Set("Content-Type", upstreamContentType(logicalRoute, c.Request.Header.Get("Content-Type")))
		applyUpstreamAuth(request, item, credential)
		applyConfiguredUpstreamAuth(request, configuredAuth, credential)
		upstreamLimits := s.accountLimits(item, keyID)
		if len(upstreamLimits) > 0 && !s.acquireDimensions(upstreamLimits) {
			lastErr = "upstream concurrency limit exceeded"
			continue
		}
		accountStarted := time.Now()
		s.concurrencyAcquired(item.AccountID)
		upstreamStarted := time.Now()
		client := s.client
		if item.UseGatewayProxy {
			if proxyClient := s.upstreamProxyClient(settings); proxyClient != nil {
				client = proxyClient
			}
		}
		response, doErr := client.Do(request)
		if dialTimer != nil {
			dialTimer.Stop()
		}
		if doErr != nil {
			attemptCancel()
			lastErr = doErr.Error()
			s.recordUpstreamOutcome(requestID, item, keyID, 0, doErr)
			attemptItem, attemptKey, attemptStarted, attemptDetail := item, keyID, upstreamStarted, doErr.Error()
			pendingAttempts = append(pendingAttempts, func() {
				s.logAttempt(requestID, attemptItem, attemptKey, attemptStarted, 502, "upstream_network_error", attemptDetail)
			})
			s.releaseDimensions(upstreamLimits)
			s.concurrencyReleased(item.AccountID, accountStarted)
			continue
		}
		if stream {
			idleTimer := time.AfterFunc(idleTimeout, attemptCancel)
			response.Body = &idleResetReader{ReadCloser: response.Body, timer: idleTimer, duration: idleTimeout, cancel: attemptCancel}
		}
		if retryEnabled && (response.StatusCode >= 500 || response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests) && index+1 < len(candidates) {
			errorBody, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			lastErr = string(errorBody)
			s.recordUpstreamOutcome(requestID, item, keyID, response.StatusCode, nil)
			attemptItem, attemptKey, attemptStarted, attemptStatus, attemptDetail := item, keyID, upstreamStarted, response.StatusCode, lastErr
			pendingAttempts = append(pendingAttempts, func() {
				s.logAttempt(requestID, attemptItem, attemptKey, attemptStarted, attemptStatus, "upstream_error", attemptDetail)
			})
			s.releaseDimensions(upstreamLimits)
			s.concurrencyReleased(item.AccountID, accountStarted)
			continue
		}
		s.recordUpstreamOutcome(requestID, item, keyID, response.StatusCode, nil)
		upstreamMS := time.Since(upstreamStarted).Milliseconds()
		s.copyResponseHeaders(response.Header, c.Writer.Header())
		restoredCount := 0
		var restoreWriter *maskingResponseWriter
		if len(restoreValues) > 0 && anyBool(s.maskingSettings()["replyRestore"]) {
			c.Writer.Header().Del("Content-Length")
			restoreWriter = newMaskingResponseWriter(c.Writer, restoreValues)
			c.Writer = restoreWriter
		}
		c.Status(response.StatusCode)
		firstByteMS := time.Since(started).Milliseconds()
		var collected bytes.Buffer
		if converted {
			collected, err = s.convertResponse(c, logicalRoute, item.Provider, stream, response)
		} else {
			err = streamResponse(c, response.Body, &collected, stream)
		}
		_ = response.Body.Close()
		if restoreWriter != nil {
			restoreWriter.Finish()
			restoredCount = restoreWriter.count
		}
		s.releaseDimensions(upstreamLimits)
		s.concurrencyReleased(item.AccountID, accountStarted)
		if err != nil {
			lastErr = err.Error()
		}
		usage := extractUsage(collected.Bytes())
		auditContext, auditCancel := context.WithTimeout(context.Background(), 10*time.Second)
		s.RecordBodyAudit(auditContext, requestID, response.StatusCode, stream, body, collected.Bytes(),
			c.Request.Header.Get("Content-Type"), response.Header.Get("Content-Type"))
		auditCancel()
		status := response.StatusCode
		resultKind := int64(0)
		errorCode := ""
		errorDetail := ""
		if status < 200 || status >= 300 {
			resultKind = 1
			errorCode = "upstream_error"
			errorDetail = truncate(collected.String(), 1024)
		}
		s.logCall(requestID, who, started, model, item.Provider, &item, keyID, logicalRoute, status, attempts, upstreamMS, firstByteMS, resultKind, errorCode, errorDetail, stream, usage)
		for _, recordAttempt := range pendingAttempts {
			recordAttempt()
		}
		s.logAttempt(requestID, item, keyID, upstreamStarted, status, errorCode, errorDetail)
		s.recordMaskingEvent(requestID, model, logicalRoute, stream, maskCount, maskingFindings, restoredCount, started, "")
		if outputCompliance := s.checkCompliance(collected.String(), true); outputCompliance.Action != "" && outputCompliance.Action != "allow" {
			s.recordComplianceAudit(requestID, model, logicalRoute, who, status, outputCompliance)
		}
		return
	}
	s.recordMaskingEvent(requestID, model, logicalRoute, stream, maskCount, maskingFindings, 0, started, lastErr)
	s.logCall(requestID, who, started, model, "", nil, 0, logicalRoute, http.StatusBadGateway, attempts, 0, 0, 1, "upstream_unavailable", lastErr, stream, nil)
	for _, recordAttempt := range pendingAttempts {
		recordAttempt()
	}
	s.writeError(c, http.StatusBadGateway, "upstream_unavailable", lastErr)
}

func (s *Service) resolveCandidates(model string, direct bool) ([]candidate, error) {
	query := `SELECT uam.id, uam.account_id, uam.request_model_name, uam.upstream_model_name,
		COALESCE(rm.protocol_type, ua.protocol_type), ua.provider, ua.account_type, ua.service_base_url, ua.priority, ua.enabled,
		ua.max_concurrency, ua.per_key_max_concurrency, ua.use_gateway_proxy
		FROM upstream_account_models uam
		JOIN upstream_accounts ua ON ua.id = uam.account_id
		LEFT JOIN request_model_definitions rm ON rm.id = uam.model_definition_id
		WHERE uam.request_model_name = ? AND uam.enabled = 1 AND ua.enabled = 1`
	if !direct {
		query += " AND COALESCE(rm.external_enabled, 1) = 1"
	}
	query += " ORDER BY ua.priority ASC, ua.health_status <> 'available', uam.id ASC"
	rows, err := s.store.Query(query, model)
	if err != nil {
		return nil, err
	}
	result := make([]candidate, 0)
	for rows.Next() {
		var item candidate
		var enabled int
		if rows.Scan(&item.AccountModelID, &item.AccountID, &item.RequestModel, &item.UpstreamModel, &item.Protocol,
			&item.Provider, &item.AccountType, &item.BaseURL, &item.Priority, &enabled,
			&item.MaxConcurrency, &item.PerKeyConcurrency, &item.UseGatewayProxy) == nil {
			item.Enabled = enabled != 0
			result = append(result, item)
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil || len(result) > 0 {
		return result, err
	}
	members, memberErr := s.store.Query(`SELECT m.request_model_name FROM model_group_members m
		JOIN model_groups g ON g.id = m.model_group_id WHERE g.name = ? ORDER BY m.sort, m.id`, model)
	if memberErr != nil {
		return nil, memberErr
	}
	defer members.Close()
	for members.Next() {
		var member string
		if members.Scan(&member) != nil || member == model {
			continue
		}
		if resolved, resolveErr := s.resolveCandidates(member, direct); resolveErr == nil && len(resolved) > 0 {
			return resolved, nil
		}
	}
	return result, nil
}

func (s *Service) credentialFor(accountID int64) (string, int64, error) {
	var encrypted string
	var keyID int64
	err := s.store.QueryRow(`SELECT id, credential_envelope FROM upstream_account_keys
		WHERE account_id = ? AND enabled = 1 AND health_status = 'available' ORDER BY quota_stage, id LIMIT 1`, accountID).
		Scan(&keyID, &encrypted)
	if err != nil {
		err = s.store.QueryRow(`SELECT id, credential_envelope FROM upstream_account_keys
			WHERE account_id = ? AND enabled = 1 AND (cooldown_until IS NULL OR cooldown_until <= ?)
			ORDER BY CASE health_status WHEN 'available' THEN 0 ELSE 1 END, quota_stage, id LIMIT 1`,
			accountID, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&keyID, &encrypted)
	}
	if err == nil {
		plain, decryptErr := s.vault.DecryptString(encrypted)
		return plain, keyID, decryptErr
	}
	if err == sql.ErrNoRows {
		var enabledKeys int
		if s.store.QueryRow("SELECT COUNT(*) FROM upstream_account_keys WHERE account_id = ? AND enabled = 1", accountID).Scan(&enabledKeys) == nil && enabledKeys > 0 {
			return "", 0, errors.New("all upstream keys are cooling down")
		}
	}
	err = s.store.QueryRow("SELECT credential_envelope FROM upstream_accounts WHERE id = ?", accountID).Scan(&encrypted)
	if err != nil {
		return "", 0, errors.New("upstream account has no credential")
	}
	plain, decryptErr := s.vault.DecryptString(encrypted)
	return plain, 0, decryptErr
}

func endpointURL(item candidate, suffix string) (string, error) {
	suffix = strings.ReplaceAll(suffix, "{model}", url.PathEscape(item.UpstreamModel))
	suffix = strings.ReplaceAll(suffix, "{baseURL}", strings.TrimRight(item.BaseURL, "/"))
	if (strings.HasPrefix(suffix, "http://") || strings.HasPrefix(suffix, "https://")) &&
		!strings.Contains(suffix, "{") {
		return suffix, nil
	}
	base := strings.TrimSpace(item.BaseURL)
	if base == "" {
		return "", errors.New("upstream account has no service base URL")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid upstream URL %q", base)
	}
	clean := strings.TrimRight(base, "/")
	if suffix == "" {
		return clean, nil
	}
	if strings.HasSuffix(suffix, ":generateContent") {
		return clean + "/models/" + url.PathEscape(item.UpstreamModel) + ":generateContent", nil
	}
	basePath := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(basePath, suffix) || strings.HasSuffix(basePath, "/"+strings.TrimLeft(suffix, "/")) {
		return clean, nil
	}
	versionless := strings.TrimPrefix(suffix, "/v1")
	if strings.HasSuffix(basePath, "/v1") {
		return clean + versionless, nil
	}
	if basePath == "" || basePath == "/" {
		return clean + suffix, nil
	}
	return clean + suffix, nil
}

func (s *Service) prepareUpstreamRequest(logicalRoute string, item candidate, body []byte, payload map[string]any, contentType string) ([]byte, string, bool) {
	suffix := routeSuffix(logicalRoute)
	converted := false
	if strings.HasPrefix(contentType, "application/json") {
		if payload == nil {
			payload = map[string]any{}
			_ = json.Unmarshal(body, &payload)
		}
		payload["model"] = item.UpstreamModel
		if strings.EqualFold(item.Provider, "anthropic") && logicalRoute != "/v1/messages" && (logicalRoute == "/v1/chat/completions" || logicalRoute == "/v1/responses") {
			payload = anthropicRequest(payload)
			suffix = "/v1/messages"
			converted = true
		} else if !strings.EqualFold(item.Provider, "anthropic") && logicalRoute == "/v1/messages" {
			payload = openAIRequest(payload)
			suffix = "/v1/chat/completions"
			converted = true
		} else if (strings.EqualFold(item.Provider, "gemini") || strings.EqualFold(item.Provider, "google")) && logicalRoute == "/v1/chat/completions" {
			payload = geminiRequest(payload)
			suffix = ":generateContent"
			converted = true
		}
		raw, _ := json.Marshal(payload)
		return raw, suffix, converted
	}
	// Multipart requests are forwarded unchanged. Upstream model selection is taken from the form field when present.
	if rewritten, rewriteErr := rewriteMultipartModel(body, contentType, item.UpstreamModel); rewriteErr == nil {
		return rewritten, suffix, false
	}
	return body, suffix, false
}

func rewriteMultipartModel(body []byte, contentType, upstreamModel string) ([]byte, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, errors.New("multipart boundary is missing")
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	var output bytes.Buffer
	writer := multipart.NewWriter(&output)
	if err := writer.SetBoundary(boundary); err != nil {
		return nil, err
	}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		headers := make(map[string][]string)
		for name, values := range part.Header {
			headers[name] = append([]string(nil), values...)
		}
		target, err := writer.CreatePart(textproto.MIMEHeader(headers))
		if err != nil {
			return nil, err
		}
		if part.FormName() == "model" {
			_, err = io.WriteString(target, upstreamModel)
		} else {
			_, err = io.Copy(target, part)
		}
		_ = part.Close()
		if err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func routeSuffix(route string) string {
	switch route {
	case "/v1/chat/completions":
		return "/v1/chat/completions"
	case "/v1/responses":
		return "/v1/responses"
	case "/v1/messages":
		return "/v1/messages"
	case "/v1/embeddings":
		return "/v1/embeddings"
	case "/v1/rerank", "/rerank":
		return "/v1/rerank"
	case "/v1/images/generations":
		return "/v1/images/generations"
	case "/v1/images/edits":
		return "/v1/images/edits"
	case "/v1/audio/transcriptions":
		return "/v1/audio/transcriptions"
	case "/v1/audio/speech":
		return "/v1/audio/speech"
	case "/v1/realtime":
		return "/v1/realtime"
	default:
		return route
	}
}

func applyUpstreamAuth(request *http.Request, item candidate, credential string) {
	provider := strings.ToLower(item.Provider)
	switch provider {
	case "anthropic":
		request.Header.Set("x-api-key", credential)
		if request.Header.Get("anthropic-version") == "" {
			request.Header.Set("anthropic-version", "2023-06-01")
		}
	case "gemini", "google":
		request.Header.Set("x-goog-api-key", credential)
	case "azure":
		request.Header.Set("api-key", credential)
	default:
		request.Header.Set("Authorization", "Bearer "+credential)
	}
}

func (s *Service) upstreamProtocolConfig(item candidate, logicalRoute string, converted bool) (string, string) {
	protocol := upstreamProtocolName(logicalRoute, item.Provider, converted)
	var route, authMode string
	if s.store.QueryRow(`SELECT route, auth_mode FROM upstream_account_protocols
		WHERE account_id = ? AND protocol = ? ORDER BY sort, id LIMIT 1`, item.AccountID, protocol).Scan(&route, &authMode) == nil {
		return strings.TrimSpace(route), strings.TrimSpace(authMode)
	}
	return "", ""
}

func upstreamProtocolName(logicalRoute, provider string, converted bool) string {
	if converted && (strings.EqualFold(provider, "gemini") || strings.EqualFold(provider, "google")) {
		return "geminiGenerateContent"
	}
	if converted && strings.EqualFold(provider, "anthropic") {
		return "anthropicMessages"
	}
	switch logicalRoute {
	case "/v1/responses":
		return "openaiResponses"
	case "/v1/messages":
		return "anthropicMessages"
	case "/v1/images/generations", "/v1/images/edits":
		return "openaiImages"
	case "/v1/audio/transcriptions":
		return "openaiTranscriptions"
	case "/v1/audio/speech":
		return "openaiSpeech"
	case "/v1/embeddings":
		return "openaiEmbeddings"
	case "/v1/realtime":
		return "openaiRealtime"
	default:
		return "openaiChatCompletions"
	}
}

func normalizeUpstreamRoute(route string) string {
	if strings.HasPrefix(route, "http://") || strings.HasPrefix(route, "https://") {
		return route
	}
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	return route
}

func applyConfiguredUpstreamAuth(request *http.Request, authMode, credential string) {
	if authMode == "" {
		return
	}
	request.Header.Del("Authorization")
	request.Header.Del("x-api-key")
	request.Header.Del("x-goog-api-key")
	switch strings.ToLower(authMode) {
	case "xapikey":
		request.Header.Set("x-api-key", credential)
	case "xgoogleapikey":
		request.Header.Set("x-goog-api-key", credential)
	case "bearer":
		request.Header.Set("Authorization", "Bearer "+credential)
	}
}

func (s *Service) copyRequestHeaders(source http.Header, target http.Header) {
	for _, name := range []string{"Accept", "User-Agent", "Anthropic-Version", "OpenAI-Beta"} {
		if value := source.Get(name); value != "" {
			target.Set(name, value)
		}
	}
}

func (s *Service) copyResponseHeaders(source http.Header, target http.Header) {
	for _, name := range []string{"Content-Type", "Cache-Control", "OpenAI-Processing-Ms", "OpenAI-Version"} {
		if value := source.Get(name); value != "" {
			target.Set(name, value)
		}
	}
}

func streamResponse(c *gin.Context, reader io.Reader, collected *bytes.Buffer, stream bool) error {
	buffer := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buffer)
		if n > 0 {
			chunk := buffer[:n]
			if collected.Len() < 8<<20 {
				_, _ = collected.Write(chunk)
			}
			if _, writeErr := c.Writer.Write(chunk); writeErr != nil {
				return writeErr
			}
			if stream {
				c.Writer.Flush()
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type usage struct {
	Input  int64
	Output int64
	Total  int64
	Cached int64
}

func extractUsage(data []byte) *usage {
	result := &usage{}
	parse := func(raw []byte) {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil {
			return
		}
		if object, ok := doc["usage"].(map[string]any); ok {
			readUsageObject(object, result)
		}
		if response, ok := doc["response"].(map[string]any); ok {
			if object, ok := response["usage"].(map[string]any); ok {
				readUsageObject(object, result)
			}
		}
		if message, ok := doc["message"].(map[string]any); ok {
			if object, ok := message["usage"].(map[string]any); ok {
				readUsageObject(object, result)
			}
		}
	}
	parse(data)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" || raw == "[DONE]" {
			continue
		}
		parse([]byte(raw))
	}
	if result.Total == 0 {
		result.Total = result.Input + result.Output
	}
	return result
}

func readUsageObject(object map[string]any, result *usage) {
	result.Input = firstInt(object, "prompt_tokens", "input_tokens", result.Input)
	result.Output = firstInt(object, "completion_tokens", "output_tokens", result.Output)
	result.Total = firstInt(object, "total_tokens", "", result.Total)
	if details, ok := object["prompt_tokens_details"].(map[string]any); ok {
		result.Cached = firstInt(details, "cached_tokens", "", result.Cached)
	}
	if details, ok := object["input_tokens_details"].(map[string]any); ok {
		result.Cached = firstInt(details, "cached_tokens", "", result.Cached)
	}
}

func (s *Service) logCall(requestID string, who caller, started time.Time, requestModel, provider string, item *candidate, keyID int64,
	route string, status int, attempts int, upstreamMS, firstByteMS int64, resultKind int64, errorCode, errorDetail string, stream bool, usageInfo *usage) {
	var accountID any
	var protocol any
	var upstreamModel any
	var accountType any
	if item != nil {
		accountID, protocol, upstreamModel, accountType = item.AccountID, protocolNumber(item.Protocol), item.UpstreamModel, item.AccountType
	}
	if usageInfo == nil {
		usageInfo = &usage{}
	}
	idBytes, _ := hex.DecodeString(requestID)
	_, err := s.store.Exec(`INSERT OR REPLACE INTO call_logs
		(request_id, source_ip, started_at_ms, user_id, api_key_id, user_group_id, client_protocol, request_model,
		 provider, account_type, upstream_account_id, upstream_protocol, upstream_model, response_status, result_kind,
		 upstream_status, stream, attempt_count, duration_ms, queue_ms, upstream_ms, first_byte_ms, error_code, error_detail,
		 usage_source, input_tokens, output_tokens, total_tokens, cached_tokens, upstream_account_key_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
		idBytes, who.SourceIP, started.UnixMilli(), who.UserID, who.APIKeyID, who.UserGroupID, protocolNumber(route), requestModel,
		provider, accountType, accountID, protocol, upstreamModel, status, resultKind, status, boolInt(stream), attempts,
		time.Since(started).Milliseconds(), upstreamMS, firstByteMS, errorCode, truncate(errorDetail, 2048),
		usageInfo.Input, usageInfo.Output, usageInfo.Total, usageInfo.Cached, nullableKeyID(keyID))
	if err != nil {
		s.logger.Error("record call log", "error", err)
	}
	if err == nil {
		s.updateUsageTotals(who.UserID, usageInfo)
		success := 0
		if status >= 200 && status < 300 {
			success = 1
		}
		_, _ = s.store.Exec(`UPDATE smart_route_decision_logs SET prompt_tokens = ?, completion_tokens = ?,
			total_tokens = ?, cached_tokens = ?, decision_succeeded = ? WHERE request_id = ? AND real_request = 1`,
			usageInfo.Input, usageInfo.Output, usageInfo.Total, usageInfo.Cached, success, requestID)
	}
}

func (s *Service) logAttempt(requestID string, item candidate, keyID int64, started time.Time, status int, code, detail string) {
	var callID int64
	idBytes, _ := hex.DecodeString(requestID)
	if s.store.QueryRow("SELECT id FROM call_logs WHERE request_id = ?", idBytes).Scan(&callID) != nil {
		return
	}
	var sequence int
	_ = s.store.QueryRow("SELECT COALESCE(MAX(sequence),0)+1 FROM call_log_attempts WHERE call_log_id = ?", callID).Scan(&sequence)
	_, _ = s.store.Exec(`INSERT OR IGNORE INTO call_log_attempts
		(call_log_id, sequence, provider, account_type, upstream_account_id, upstream_endpoint_id, upstream_protocol, upstream_model,
		 upstream_status, error_code, error_detail, duration_ms, upstream_account_key_id)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)`, callID, sequence, item.Provider, item.AccountType, item.AccountID,
		protocolNumber(item.Protocol), item.UpstreamModel, status, code, truncate(detail, 1024), time.Since(started).Milliseconds(), nullableKeyID(keyID))
}

func (s *Service) gatewaySettings() map[string]any {
	if s.settingsOverride != nil {
		if override, ok := s.settingsOverride["gateway"].(map[string]any); ok {
			result := map[string]any{"requestTimeoutSeconds": 120}
			for key, value := range override {
				result[key] = value
			}
			return result
		}
	}
	result := map[string]any{"requestTimeoutSeconds": 120}
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'gateway.settings'").Scan(&raw) == nil {
		_ = json.Unmarshal([]byte(raw), &result)
	}
	return result
}

func (s *Service) maxBodyBytes() int64 {
	settings := s.gatewaySettings()
	return int64(intValueDefault(settings["maxBodyMb"], 128)) << 20
}

func extractModel(body []byte, contentType string) (string, map[string]any) {
	if strings.HasPrefix(contentType, "multipart/form-data") {
		_, params, err := mime.ParseMediaType(contentType)
		if err == nil {
			reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				part, err := reader.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "model" {
					raw, _ := io.ReadAll(io.LimitReader(part, 4096))
					_ = part.Close()
					return strings.TrimSpace(string(raw)), nil
				}
				_ = part.Close()
			}
		}
		return "", nil
	}
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return "", nil
	}
	model, _ := payload["model"].(string)
	return strings.TrimSpace(model), payload
}

func upstreamContentType(route, original string) string {
	if strings.HasPrefix(original, "multipart/form-data") {
		return original
	}
	return "application/json"
}

func (s *Service) writeError(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"message": message, "type": "invalid_request_error", "code": code}})
}

func newRequestID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

func protocolNumber(value any) int {
	switch strings.ToLower(fmt.Sprint(value)) {
	case "openai_chat", "/v1/chat/completions", "chat_completions", "text":
		return 1
	case "openai_responses", "/v1/responses", "responses":
		return 2
	case "anthropic", "anthropic_messages", "/v1/messages", "messages":
		return 3
	case "embeddings", "embedding", "/v1/embeddings":
		return 4
	case "rerank", "/v1/rerank":
		return 5
	default:
		return 1
	}
}

func firstInt(object map[string]any, a, b string, fallback int64) int64 {
	if value, ok := numberValue(object[a]); ok {
		return value
	}
	if b != "" {
		if value, ok := numberValue(object[b]); ok {
			return value
		}
	}
	return fallback
}

func numberValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	}
	return 0, false
}

func intValueDefault(value any, fallback int) int {
	if parsed, ok := numberValue(value); ok {
		return int(parsed)
	}
	return fallback
}

func jsonBool(object map[string]any, key string) bool {
	if object == nil {
		return false
	}
	value, _ := object[key].(bool)
	return value
}

func nullableKeyID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
