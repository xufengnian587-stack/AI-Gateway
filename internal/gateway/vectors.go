package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

func (s *Service) VectorServiceConfigured() bool {
	accountID, modelID, _, _ := s.vectorServiceTarget()
	return accountID > 0 && modelID > 0
}

func (s *Service) Embed(ctx context.Context, texts []string) ([][]float64, error) {
	accountID, modelID, upstreamModel, baseURL := s.vectorServiceTarget()
	if accountID <= 0 || modelID <= 0 {
		return nil, errors.New("vector service is not configured")
	}
	credential, _, err := s.credentialFor(accountID)
	if err != nil {
		return nil, err
	}
	endpoint, err := endpointURL(candidate{BaseURL: baseURL}, "/v1/embeddings")
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{"model": upstreamModel, "input": texts})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+credential)
	if strings.Contains(strings.ToLower(baseURL), "generativelanguage.googleapis.com") {
		request.Header.Set("x-goog-api-key", credential)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("embedding upstream returned HTTP %d: %s", response.StatusCode, truncate(string(raw), 512))
	}
	var payload struct {
		Data []struct {
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Embeddings [][]float64 `json:"embeddings"`
		Embedding  []float64   `json:"embedding"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode embedding response: %w", err)
	}
	result := make([][]float64, 0, len(texts))
	if len(payload.Data) > 0 {
		for _, item := range payload.Data {
			result = append(result, item.Embedding)
		}
	} else if len(payload.Embeddings) > 0 {
		result = append(result, payload.Embeddings...)
	} else if len(payload.Embedding) > 0 {
		result = append(result, payload.Embedding)
	}
	if len(result) != len(texts) {
		return nil, fmt.Errorf("embedding upstream returned %d vectors for %d inputs", len(result), len(texts))
	}
	for _, vector := range result {
		if len(vector) == 0 {
			return nil, errors.New("embedding upstream returned an empty vector")
		}
	}
	_ = modelID
	return result, nil
}

func (s *Service) vectorServiceTarget() (int64, int64, string, string) {
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'vector_service.settings'").Scan(&raw) != nil {
		return 0, 0, "", ""
	}
	var settings struct {
		AccountID      int64 `json:"accountID"`
		AccountModelID int64 `json:"accountModelID"`
	}
	if json.Unmarshal([]byte(raw), &settings) != nil {
		return 0, 0, "", ""
	}
	var upstreamModel string
	var baseURL string
	var accountID int64
	if s.store.QueryRow(`SELECT uam.upstream_model_name, ua.service_base_url, ua.id
		FROM upstream_account_models uam JOIN upstream_accounts ua ON ua.id = uam.account_id
		WHERE uam.id = ? AND uam.account_id = ? AND uam.enabled = 1 AND ua.enabled = 1`,
		settings.AccountModelID, settings.AccountID).Scan(&upstreamModel, &baseURL, &accountID) != nil {
		return 0, 0, "", ""
	}
	return accountID, settings.AccountModelID, upstreamModel, baseURL
}

func (s *Service) VectorServiceStatus() (configured, available bool, message string) {
	accountID, modelID, upstreamModel, baseURL := s.vectorServiceTarget()
	if accountID == 0 || modelID == 0 {
		return false, false, "vector service account model is missing or disabled"
	}
	if _, _, err := s.credentialFor(accountID); err != nil {
		return true, false, err.Error()
	}
	if strings.TrimSpace(upstreamModel) == "" || strings.TrimSpace(baseURL) == "" {
		return true, false, "vector service upstream endpoint is incomplete"
	}
	return true, true, ""
}

func VectorJSON(vector []float64) (string, error) {
	raw, err := json.Marshal(vector)
	return string(raw), err
}

func ParseVector(raw string) []float64 {
	var vector []float64
	_ = json.Unmarshal([]byte(raw), &vector)
	return vector
}

func CosineSimilarity(left, right []float64) float64 {
	if len(left) == 0 || len(left) != len(right) {
		return 0
	}
	var dot, leftNorm, rightNorm float64
	for index := range left {
		dot += left[index] * right[index]
		leftNorm += left[index] * left[index]
		rightNorm += right[index] * right[index]
	}
	if leftNorm == 0 || rightNorm == 0 {
		return 0
	}
	return dot / (math.Sqrt(leftNorm) * math.Sqrt(rightNorm))
}

func (s *Service) VectorServiceSummary() map[string]any {
	configured, available, message := s.VectorServiceStatus()
	return map[string]any{"configured": configured, "available": available, "runtimeError": message}
}

func (s *Service) EmbeddingTimeout() time.Duration { return 60 * time.Second }
