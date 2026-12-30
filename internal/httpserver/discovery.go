package httpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) discoverUpstreamModels(c *gin.Context, accountID int64) {
	var payload struct {
		Provider       string `json:"provider"`
		ServiceBaseURL string `json:"serviceBaseURL"`
		Credential     string `json:"credential"`
		ProtocolType   string `json:"protocolType"`
	}
	if c.Request.ContentLength != 0 {
		if !bindJSON(c, &payload) {
			return
		}
	}
	if accountID > 0 {
		var accountCredential string
		err := s.store.QueryRow(`SELECT provider, service_base_url, protocol_type, credential_envelope
			FROM upstream_accounts WHERE id = ?`, accountID).Scan(&payload.Provider, &payload.ServiceBaseURL, &payload.ProtocolType, &accountCredential)
		if err != nil {
			fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
			return
		}
		encrypted := ""
		_ = s.store.QueryRow(`SELECT credential_envelope FROM upstream_account_keys
			WHERE account_id = ? AND enabled = 1 AND health_status = 'available' ORDER BY quota_stage, id LIMIT 1`, accountID).Scan(&encrypted)
		if encrypted == "" {
			encrypted = accountCredential
		}
		if encrypted != "" {
			payload.Credential, _ = s.vault.DecryptString(encrypted)
		}
	}
	base := strings.TrimRight(strings.TrimSpace(payload.ServiceBaseURL), "/")
	if base == "" {
		base = strings.TrimRight(defaultProviderBaseURL(payload.Provider), "/")
	}
	if base == "" {
		fail(c, http.StatusBadRequest, "service_base_url_required", "service base URL is required for model discovery")
		return
	}
	target := base + "/models"
	request, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, target, nil)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_service_base_url", "service base URL is invalid")
		return
	}
	switch strings.ToLower(payload.Provider) {
	case "anthropic":
		request.Header.Set("x-api-key", payload.Credential)
		request.Header.Set("anthropic-version", "2023-06-01")
	case "gemini", "google":
		request.Header.Set("x-goog-api-key", payload.Credential)
	default:
		if payload.Credential != "" {
			request.Header.Set("Authorization", "Bearer "+payload.Credential)
		}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		fail(c, http.StatusBadGateway, "model_discovery_failed", "could not discover upstream models: "+err.Error())
		return
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		fail(c, http.StatusBadGateway, "model_discovery_failed", "upstream model discovery returned HTTP "+response.Status)
		return
	}
	models := parseDiscoveredModels(body, payload.ProtocolType)
	if models == nil {
		fail(c, http.StatusBadGateway, "model_discovery_invalid_response", "upstream model discovery response is invalid")
		return
	}
	c.JSON(http.StatusOK, gin.H{"models": models})
}

func parseDiscoveredModels(body []byte, protocolType string) []gin.H {
	if protocolType == "" {
		protocolType = "text"
	}
	result := make([]gin.H, 0)
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		result = append(result, gin.H{
			"requestModelName": name, "upstreamModelName": name, "protocolType": protocolType,
			"protocols":  defaultModelProtocols(protocolType),
			"attributes": normalizedModelAttributes(map[string]any{}, protocolType),
		})
	}
	var document map[string]any
	if json.Unmarshal(body, &document) != nil {
		return nil
	}
	if data, ok := document["data"].([]any); ok {
		for _, value := range data {
			if item, ok := value.(map[string]any); ok {
				if id, ok := item["id"].(string); ok {
					add(id)
				}
			}
		}
	}
	if values, ok := document["models"].([]any); ok {
		for _, value := range values {
			switch item := value.(type) {
			case string:
				add(strings.TrimPrefix(item, "models/"))
			case map[string]any:
				if name, ok := item["name"].(string); ok {
					add(strings.TrimPrefix(name, "models/"))
				} else if name, ok := item["model"].(string); ok {
					add(name)
				}
			}
		}
	}
	return result
}
