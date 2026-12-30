package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"
)

func (s *Service) handleRealtime(c *gin.Context) {
	userID, apiKeyID, groupID, ok := s.authenticateAPIKey(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"message": "invalid API key", "type": "authentication_error", "code": "invalid_api_key"}})
		return
	}
	model := strings.TrimSpace(c.Query("model"))
	if model == "" {
		s.writeError(c, http.StatusBadRequest, "model_required", "realtime connection requires a model query parameter")
		return
	}
	if !s.modelAllowedForGroup(groupID, model, false) {
		s.writeError(c, http.StatusForbidden, "model_access_denied", "model is not authorized for this user group")
		return
	}
	who := caller{UserID: userID, APIKeyID: apiKeyID, UserGroupID: groupID, SourceIP: c.ClientIP()}
	settings := s.gatewaySettings()
	who.SourceIP = requestSourceIP(c, settings)
	if !sourceAllowed(settings, who.SourceIP) {
		s.writeError(c, http.StatusForbidden, "source_ip_denied", "source IP is not allowed")
		return
	}
	if available, used, quota := s.quotaAvailable(who); !available {
		usedText, quotaText := quotaNumbers(used, quota)
		s.writeError(c, http.StatusTooManyRequests, "token_quota_exceeded", "token quota exceeded ("+usedText+"/"+quotaText+")")
		return
	}
	if !s.acquireGlobalRequest(intValueDefault(settings["maxConcurrency"], 30),
		intValueDefault(settings["queueSize"], 0), intValueDefault(settings["queueTimeoutSeconds"], 3)) {
		s.writeError(c, http.StatusTooManyRequests, "concurrency_limit_exceeded", "gateway concurrency limit exceeded")
		return
	}
	defer s.inflight.Add(-1)
	releaseActivity := s.trackActive(userID, groupID, model, true)
	defer releaseActivity()
	candidates, err := s.resolveCandidates(model, false)
	if err != nil || len(candidates) == 0 {
		s.writeError(c, http.StatusNotFound, "model_not_found", "no enabled upstream deployment for model "+model)
		return
	}
	var item candidate
	var keyID int64
	var upstream *websocket.Conn
	var lastErr string
	for index, candidate := range candidates {
		if index >= 4 {
			break
		}
		credential, credentialKeyID, credentialErr := s.credentialFor(candidate.AccountID)
		if credentialErr != nil {
			lastErr = credentialErr.Error()
			continue
		}
		target, targetErr := endpointURL(candidate, "/v1/realtime")
		if targetErr != nil {
			lastErr = targetErr.Error()
			continue
		}
		parsed, _ := url.Parse(target)
		query := parsed.Query()
		query.Set("model", candidate.UpstreamModel)
		parsed.RawQuery = query.Encode()
		if parsed.Scheme == "http" {
			parsed.Scheme = "ws"
		} else if parsed.Scheme == "https" {
			parsed.Scheme = "wss"
		}
		header := http.Header{}
		request := &http.Request{Header: header}
		applyUpstreamAuth(request, candidate, credential)
		header.Set("User-Agent", "AI-Gateway/"+versionString)
		dialContext, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
		connection, _, dialErr := websocket.Dial(dialContext, parsed.String(), &websocket.DialOptions{HTTPHeader: header})
		cancel()
		if dialErr != nil {
			lastErr = dialErr.Error()
			continue
		}
		item, keyID, upstream = candidate, credentialKeyID, connection
		break
	}
	if upstream == nil {
		s.writeError(c, http.StatusBadGateway, "upstream_unavailable", "could not connect to realtime upstream: "+lastErr)
		return
	}
	client, err := websocket.Accept(c.Writer, c.Request, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		_ = upstream.Close(websocket.StatusNormalClosure, "")
		return
	}
	started := time.Now()
	requestID := newRequestID()
	ctx, cancelRelay := context.WithCancel(c.Request.Context())
	defer cancelRelay()
	usageInfo := &usage{}
	go relayWebSocket(ctx, client, upstream, nil)
	relayWebSocket(ctx, upstream, client, usageInfo)
	_, _ = client.Close(websocket.StatusNormalClosure, ""), upstream.Close(websocket.StatusNormalClosure, "")
	s.logCall(requestID, who, started, model, item.Provider, &item, keyID, "/v1/realtime", http.StatusSwitchingProtocols,
		1, time.Since(started).Milliseconds(), 0, 0, "", "", true, usageInfo)
}

func relayWebSocket(ctx context.Context, source, target *websocket.Conn, usageInfo *usage) {
	for {
		messageType, data, err := source.Read(ctx)
		if err != nil {
			return
		}
		if err := target.Write(ctx, messageType, data); err != nil {
			return
		}
		if usageInfo != nil && messageType == websocket.MessageText {
			updateRealtimeUsage(data, usageInfo)
		}
	}
}

func updateRealtimeUsage(data []byte, usageInfo *usage) {
	var event map[string]any
	if json.Unmarshal(data, &event) != nil {
		return
	}
	response, _ := event["response"].(map[string]any)
	usageObject, _ := response["usage"].(map[string]any)
	if usageObject == nil {
		usageObject, _ = event["usage"].(map[string]any)
	}
	if usageObject == nil {
		return
	}
	if value, ok := usageObject["input_tokens"].(float64); ok {
		usageInfo.Input = int64(value)
	}
	if value, ok := usageObject["output_tokens"].(float64); ok {
		usageInfo.Output = int64(value)
	}
	if value, ok := usageObject["total_tokens"].(float64); ok {
		usageInfo.Total = int64(value)
	}
	if usageInfo.Total == 0 {
		usageInfo.Total = usageInfo.Input + usageInfo.Output
	}
}

const versionString = "v1.8.3"
