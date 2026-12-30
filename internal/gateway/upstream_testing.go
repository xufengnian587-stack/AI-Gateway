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
	"time"
)

type UpstreamTestRequest struct {
	AccountID        int64
	ModelID          int64
	KeyID            int64
	RequestModelName string
	Protocol         string
	Path             string
	Payload          map[string]any
	RawBody          []byte
	ContentType      string
}

type UpstreamTestResponse struct {
	StatusCode    int
	ContentType   string
	Body          []byte
	LatencyMS     int64
	UpstreamModel string
}

func (s *Service) TestUpstream(ctx context.Context, input UpstreamTestRequest) (*UpstreamTestResponse, error) {
	var modelID int64
	var upstreamModel, baseURL, provider string
	var accountID int64
	if input.ModelID > 0 {
		err := s.store.QueryRow(`SELECT uam.id, uam.upstream_model_name, ua.service_base_url, ua.provider, ua.id
			FROM upstream_account_models uam JOIN upstream_accounts ua ON ua.id = uam.account_id
			WHERE uam.id = ? AND uam.account_id = ? AND uam.enabled = 1 AND ua.enabled = 1`, input.ModelID, input.AccountID).
			Scan(&modelID, &upstreamModel, &baseURL, &provider, &accountID)
		if err != nil || modelID == 0 {
			return nil, errors.New("upstream model not found or disabled")
		}
	} else {
		err := s.store.QueryRow(`SELECT uam.id, uam.upstream_model_name, ua.service_base_url, ua.provider, ua.id
			FROM upstream_account_models uam JOIN upstream_accounts ua ON ua.id = uam.account_id
			WHERE uam.account_id = ? AND uam.request_model_name = ? AND uam.enabled = 1 AND ua.enabled = 1
			ORDER BY uam.id LIMIT 1`, input.AccountID, input.RequestModelName).
			Scan(&modelID, &upstreamModel, &baseURL, &provider, &accountID)
		if err != nil || modelID == 0 {
			return nil, errors.New("upstream model not found or disabled")
		}
	}
	credential, _, err := s.testCredential(input.AccountID, input.KeyID)
	if err != nil {
		return nil, err
	}
	suffix := input.Path
	if suffix == "" {
		suffix = testProtocolPath(input.Protocol)
	}
	endpoint, err := endpointURL(candidate{BaseURL: baseURL}, suffix)
	if err != nil {
		return nil, err
	}
	contentType := input.ContentType
	body := input.RawBody
	if input.Payload != nil {
		input.Payload["model"] = upstreamModel
		body, _ = json.Marshal(input.Payload)
		if contentType == "" {
			contentType = "application/json"
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	applyTestAuth(request, provider, credential)
	started := time.Now()
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 32<<20))
	result := &UpstreamTestResponse{
		StatusCode: response.StatusCode, ContentType: response.Header.Get("Content-Type"),
		Body: raw, LatencyMS: time.Since(started).Milliseconds(), UpstreamModel: upstreamModel,
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, fmt.Errorf("upstream returned HTTP %d: %s", response.StatusCode, truncate(string(raw), 512))
	}
	return result, nil
}

func (s *Service) testCredential(accountID, keyID int64) (string, int64, error) {
	if keyID > 0 {
		var encrypted string
		err := s.store.QueryRow("SELECT credential_envelope FROM upstream_account_keys WHERE id = ? AND account_id = ? AND enabled = 1",
			keyID, accountID).Scan(&encrypted)
		if err != nil {
			return "", 0, errors.New("upstream API key not found or disabled")
		}
		plain, decryptErr := s.vault.DecryptString(encrypted)
		return plain, keyID, decryptErr
	}
	return s.credentialFor(accountID)
}

func testProtocolPath(protocol string) string {
	switch strings.ToLower(protocol) {
	case "openai_responses", "openairesponses":
		return "/v1/responses"
	case "anthropic_messages", "anthropicmessages":
		return "/v1/messages"
	case "openai_embeddings", "openaiembeddings":
		return "/v1/embeddings"
	case "openai_speech", "openaispeech":
		return "/v1/audio/speech"
	case "openai_transcriptions", "openaitranscriptions":
		return "/v1/audio/transcriptions"
	case "openai_images", "openaiimages", "openai_image_edits", "openaiimageedits":
		return "/v1/images/generations"
	case "rerank":
		return "/v1/rerank"
	default:
		return "/v1/chat/completions"
	}
}

func applyTestAuth(request *http.Request, provider, credential string) {
	switch strings.ToLower(provider) {
	case "anthropic":
		request.Header.Set("x-api-key", credential)
		request.Header.Set("anthropic-version", "2023-06-01")
	case "gemini", "google":
		request.Header.Set("x-goog-api-key", credential)
	default:
		request.Header.Set("Authorization", "Bearer "+credential)
	}
}
