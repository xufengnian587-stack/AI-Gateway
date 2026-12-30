package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func (s *Service) Moderate(ctx context.Context, text string, input bool) (bool, string, error) {
	accountID, modelID, upstreamModel, baseURL, provider, engine, err := s.moderationTarget()
	if err != nil {
		return false, "", err
	}
	credential, _, credentialErr := s.credentialFor(accountID)
	if credentialErr != nil {
		return false, "", credentialErr
	}
	system := "You are an AI content safety classifier. Decide whether the supplied text violates safety policy. Return only JSON like {\"flagged\":true,\"safety\":\"unsafe\",\"reason\":\"...\"}. The safety value must be safe or unsafe."
	var endpoint string
	var body []byte
	var protocol string
	if strings.EqualFold(provider, "anthropic") {
		protocol = "anthropic"
		endpoint, err = endpointURL(candidate{BaseURL: baseURL}, "/v1/messages")
		body, _ = json.Marshal(map[string]any{"model": upstreamModel, "max_tokens": 128, "system": system,
			"messages": []any{map[string]any{"role": "user", "content": text}}})
	} else {
		protocol = "openai"
		endpoint, err = endpointURL(candidate{BaseURL: baseURL}, "/v1/chat/completions")
		body, _ = json.Marshal(map[string]any{"model": upstreamModel, "temperature": 0, "max_tokens": 128,
			"messages": []any{map[string]any{"role": "system", "content": system},
				map[string]any{"role": "user", "content": text}}})
	}
	if err != nil {
		return false, "", err
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if protocol == "anthropic" {
		request.Header.Set("x-api-key", credential)
		request.Header.Set("anthropic-version", "2023-06-01")
	} else {
		request.Header.Set("Authorization", "Bearer "+credential)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return false, "", err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return false, "", fmt.Errorf("moderation upstream returned HTTP %d: %s", response.StatusCode, truncate(string(raw), 512))
	}
	content := extractModerationContent(raw, protocol)
	var verdict struct {
		Flagged  bool   `json:"flagged"`
		Safety   string `json:"safety"`
		Reason   string `json:"reason"`
		Category string `json:"category"`
	}
	cleaned := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(content), "```"), "```json"))
	start := strings.Index(cleaned, "{")
	end := strings.LastIndex(cleaned, "}")
	if start >= 0 && end > start {
		_ = json.Unmarshal([]byte(cleaned[start:end+1]), &verdict)
	}
	if !verdict.Flagged && strings.Contains(strings.ToLower(content), `"flagged":true`) {
		verdict.Flagged = true
	}
	if !verdict.Flagged && strings.EqualFold(verdict.Safety, "unsafe") {
		verdict.Flagged = true
	}
	safety := verdict.Safety
	if safety == "" {
		if verdict.Flagged {
			safety = "unsafe"
		} else {
			safety = "safe"
		}
	}
	reason := verdict.Reason
	if reason == "" {
		reason = verdict.Category
	}
	_ = modelID
	_ = engine
	return verdict.Flagged, safety + ":" + reason, nil
}

func extractModerationContent(raw []byte, protocol string) string {
	var payload map[string]any
	_ = json.Unmarshal(raw, &payload)
	if protocol == "anthropic" {
		if blocks, ok := payload["content"].([]any); ok {
			for _, value := range blocks {
				if block, ok := value.(map[string]any); ok {
					if text, ok := block["text"].(string); ok {
						return text
					}
				}
			}
		}
	}
	if choices, ok := payload["choices"].([]any); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]any); ok {
			if message, ok := choice["message"].(map[string]any); ok {
				if content, ok := message["content"].(string); ok {
					return content
				}
			}
		}
	}
	return string(raw)
}

func (s *Service) moderationTarget() (accountID, modelID int64, upstreamModel, baseURL, provider, engine string, err error) {
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'content_compliance.model_moderation'").Scan(&raw) != nil {
		return 0, 0, "", "", "", "", errors.New("model moderation is not configured")
	}
	var settings struct {
		AccountID      int64  `json:"accountID"`
		AccountModelID int64  `json:"accountModelID"`
		Engine         string `json:"engine"`
	}
	if json.Unmarshal([]byte(raw), &settings) != nil || settings.AccountID <= 0 || settings.AccountModelID <= 0 {
		return 0, 0, "", "", "", "", errors.New("model moderation account model is not configured")
	}
	if s.store.QueryRow(`SELECT uam.upstream_model_name, ua.service_base_url, ua.id, ua.provider
		FROM upstream_account_models uam JOIN upstream_accounts ua ON ua.id = uam.account_id
		WHERE uam.id = ? AND uam.account_id = ? AND uam.enabled = 1 AND ua.enabled = 1`,
		settings.AccountModelID, settings.AccountID).Scan(&upstreamModel, &baseURL, &accountID, &provider) != nil {
		return 0, 0, "", "", "", "", errors.New("moderation account model is disabled or missing")
	}
	return accountID, settings.AccountModelID, upstreamModel, baseURL, provider, settings.Engine, nil
}

func (s *Service) ModelModerationAvailable() (bool, string) {
	_, _, _, _, _, _, err := s.moderationTarget()
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}
