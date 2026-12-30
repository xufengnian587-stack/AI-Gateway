package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Service) RouteTest(ctx context.Context, apiKeyID int64, logicalRoute string, body []byte, draft map[string]any) (
	requestID string, status int, reply, selectedModel, errorCode, errorMessage string, nodeIDs []string) {
	var userID int64
	_ = s.store.QueryRow("SELECT user_id FROM api_keys WHERE id = ?", apiKeyID).Scan(&userID)
	var groupID int64
	_ = s.store.QueryRow("SELECT user_group_id FROM users WHERE id = ?", userID).Scan(&groupID)
	overrides := map[string]any{}
	for section, key := range map[string]string{
		"gateway": "gateway", "masking": "masking", "compliance": "compliance", "smart": "smartRouting",
	} {
		if value, ok := draft[key].(map[string]any); ok {
			overrides[section] = value
		}
	}
	if smart, ok := overrides["smart"].(map[string]any); ok {
		smart["configured"] = true
		smart["enabled"] = boolValue(smart["enabled"])
	}
	clone := New(s.cfg, s.store, s.vault, s.logger)
	clone.client = s.client
	clone.settingsOverride = overrides
	recorder := httptest.NewRecorder()
	ginContext, _ := gin.CreateTestContext(recorder)
	request := httptest.NewRequest(http.MethodPost, logicalRoute, bytes.NewReader(body)).
		WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	ginContext.Request = request
	nodeIDs = []string{"request", "masking", "compliance", "smart_routing", "dispatch"}
	started := time.Now()
	clone.serve(ginContext, caller{UserID: userID, APIKeyID: apiKeyID, UserGroupID: groupID, Direct: true}, logicalRoute)
	requestID = cRequestID(recorder)
	_ = started
	status = recorder.Code
	responseBody := recorder.Body.Bytes()
	var payload map[string]any
	_ = json.Unmarshal(responseBody, &payload)
	reply = extractRouteReply(payload, responseBody)
	selectedModel = stringValue(payload["model"])
	if selectedModel == "" {
		var requestPayload map[string]any
		_ = json.Unmarshal(body, &requestPayload)
		selectedModel = stringValue(requestPayload["model"])
	}
	if errorObject, ok := payload["error"].(map[string]any); ok {
		errorCode = stringValue(errorObject["code"])
		errorMessage = stringValue(errorObject["message"])
	}
	if status >= 400 && errorMessage == "" {
		errorMessage = strings.TrimSpace(string(responseBody))
	}
	return
}

func extractRouteReply(payload map[string]any, raw []byte) string {
	if choices, ok := payload["choices"].([]any); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]any); ok {
			if message, ok := choice["message"].(map[string]any); ok {
				if content, ok := message["content"].(string); ok {
					return content
				}
			}
		}
	}
	if content, ok := payload["content"].([]any); ok && len(content) > 0 {
		if block, ok := content[0].(map[string]any); ok {
			if text, ok := block["text"].(string); ok {
				return text
			}
		}
	}
	if text, ok := payload["text"].(string); ok {
		return text
	}
	return string(raw)
}

func cRequestID(recorder *httptest.ResponseRecorder) string {
	requestID := recorder.Header().Get("X-Request-Id")
	if requestID == "" {
		requestID = newRequestID()
	}
	return requestID
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}
