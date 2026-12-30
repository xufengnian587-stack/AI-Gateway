package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type BodyAuditProbeConfig struct {
	Endpoint   string `json:"endpoint"`
	AuthMode   string `json:"authMode"`
	Username   string `json:"username"`
	Credential string `json:"credential"`
}

type bodyAuditConfig struct {
	Endpoint   string
	AuthMode   string
	Username   string
	Credential string
	Index      string
}

func (s *Service) bodyAuditConfig() (bodyAuditConfig, error) {
	if raw := s.settingValue("body_audit.settings"); raw != "" {
		var settings struct {
			Elasticsearch struct {
				Endpoint             string `json:"endpoint"`
				AuthMode             string `json:"authMode"`
				Username             string `json:"username"`
				Credential           string `json:"credential"`
				CredentialCiphertext string `json:"credentialCiphertext"`
			} `json:"elasticsearch"`
		}
		if json.Unmarshal([]byte(raw), &settings) == nil && strings.TrimSpace(settings.Elasticsearch.Endpoint) != "" {
			credential := settings.Elasticsearch.Credential
			if settings.Elasticsearch.CredentialCiphertext != "" {
				if plain, err := s.vault.DecryptString(settings.Elasticsearch.CredentialCiphertext); err == nil {
					credential = plain
				}
			}
			return bodyAuditConfig{Endpoint: strings.TrimRight(settings.Elasticsearch.Endpoint, "/"),
				AuthMode: settings.Elasticsearch.AuthMode, Username: settings.Elasticsearch.Username,
				Credential: credential, Index: s.bodyAuditIndex()}, nil
		}
	}
	if !s.cfg.Elasticsearch.Enabled || len(s.cfg.Elasticsearch.URLs) == 0 {
		return bodyAuditConfig{}, errors.New("Elasticsearch body audit is not configured")
	}
	authMode, credential := "", s.cfg.Elasticsearch.Password
	if s.cfg.Elasticsearch.APIKey != "" {
		authMode, credential = "apiKey", s.cfg.Elasticsearch.APIKey
	} else if credential != "" {
		authMode = "basic"
	}
	return bodyAuditConfig{Endpoint: strings.TrimRight(s.cfg.Elasticsearch.URLs[0], "/"), AuthMode: authMode,
		Username: s.cfg.Elasticsearch.Username, Credential: credential, Index: s.bodyAuditIndex()}, nil
}

func (s *Service) bodyAuditIndex() string {
	prefix := strings.Trim(strings.TrimSpace(s.cfg.Elasticsearch.IndexPrefix), "-")
	if prefix == "" {
		prefix = "ai-gateway"
	}
	return prefix + "-body-audit"
}

func (s *Service) TestBodyAudit(ctx context.Context, override *BodyAuditProbeConfig) (string, string, error) {
	config, err := s.bodyAuditConfig()
	if override != nil {
		config = bodyAuditConfig{Endpoint: strings.TrimRight(override.Endpoint, "/"), AuthMode: override.AuthMode,
			Username: override.Username, Credential: override.Credential, Index: config.Index}
		err = nil
	}
	if err != nil {
		return "", "", err
	}
	if parsed, parseErr := url.Parse(config.Endpoint); parseErr != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", "", errors.New("invalid Elasticsearch endpoint")
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, config.Endpoint+"/", nil)
	applyElasticsearchAuth(request, config)
	response, err := s.client.Do(request)
	if err != nil {
		return "", "", err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", "", fmt.Errorf("Elasticsearch returned HTTP %d: %s", response.StatusCode, truncate(string(raw), 256))
	}
	var root struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if json.Unmarshal(raw, &root) != nil || root.Version.Number == "" {
		return "", "", errors.New("Elasticsearch returned an invalid version response")
	}
	return "healthy", root.Version.Number, nil
}

func applyElasticsearchAuth(request *http.Request, config bodyAuditConfig) {
	switch strings.ToLower(config.AuthMode) {
	case "apikey":
		if config.Credential != "" {
			request.Header.Set("Authorization", "ApiKey "+config.Credential)
		}
	case "basic":
		request.SetBasicAuth(config.Username, config.Credential)
	default:
		if config.Credential != "" {
			request.Header.Set("Authorization", "ApiKey "+config.Credential)
		}
	}
}

type bodyAuditSide struct {
	Available       bool   `json:"available"`
	Body            string `json:"body"`
	OriginalBytes   int64  `json:"originalBytes"`
	StoredBytes     int64  `json:"storedBytes"`
	Truncated       bool   `json:"truncated"`
	ContentType     string `json:"contentType"`
	ContentEncoding string `json:"contentEncoding"`
	SHA256          string `json:"sha256"`
}

type bodyAuditDocument struct {
	RequestID  string        `json:"requestId"`
	CreatedAt  string        `json:"createdAt"`
	StatusCode int           `json:"statusCode"`
	Stream     bool          `json:"stream"`
	Request    bodyAuditSide `json:"request"`
	Response   bodyAuditSide `json:"response"`
}

func bodyAuditSideValue(body []byte, limit int, contentType string) bodyAuditSide {
	if limit <= 0 {
		limit = 1024 * 1024
	}
	stored := body
	truncated := false
	if len(stored) > limit {
		stored = stored[:limit]
		truncated = true
	}
	digest := sha256.Sum256(body)
	return bodyAuditSide{Available: true, Body: string(stored), OriginalBytes: int64(len(body)),
		StoredBytes: int64(len(stored)), Truncated: truncated, ContentType: contentType,
		ContentEncoding: "", SHA256: hex.EncodeToString(digest[:])}
}

func (s *Service) RecordBodyAudit(ctx context.Context, requestID string, status int, stream bool,
	requestBody, responseBody []byte, requestContentType, responseContentType string) {
	raw := s.settingValue("body_audit.settings")
	if raw == "" {
		return
	}
	var settings struct {
		Enabled        bool `json:"enabled"`
		RequestMaxKiB  int  `json:"requestMaxKiB"`
		ResponseMaxKiB int  `json:"responseMaxKiB"`
	}
	if json.Unmarshal([]byte(raw), &settings) != nil || !settings.Enabled {
		return
	}
	config, err := s.bodyAuditConfig()
	if err != nil {
		return
	}
	document := bodyAuditDocument{
		RequestID: requestID, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), StatusCode: status, Stream: stream,
		Request:  bodyAuditSideValue(requestBody, settings.RequestMaxKiB*1024, requestContentType),
		Response: bodyAuditSideValue(responseBody, settings.ResponseMaxKiB*1024, responseContentType),
	}
	body, _ := json.Marshal(document)
	target := config.Endpoint + "/" + url.PathEscape(config.Index) + "/_doc/" + url.PathEscape(requestID) + "?refresh=wait_for"
	request, _ := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	applyElasticsearchAuth(request, config)
	response, err := s.client.Do(request)
	if err != nil {
		s.bodyAuditWriteDrops.Add(1)
		s.bodyAuditFailureSince.CompareAndSwap(0, time.Now().UnixMilli())
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		s.bodyAuditWriteDrops.Add(1)
		s.bodyAuditFailureSince.CompareAndSwap(0, time.Now().UnixMilli())
		return
	}
	s.bodyAuditSubmitted.Add(1)
	s.bodyAuditLastSuccess.Store(time.Now().UnixMilli())
	s.bodyAuditFailureSince.Store(0)
}

func (s *Service) GetBodyAudit(ctx context.Context, requestID string) (map[string]any, bool, error) {
	config, err := s.bodyAuditConfig()
	if err != nil {
		return nil, false, err
	}
	target := config.Endpoint + "/" + url.PathEscape(config.Index) + "/_doc/" + url.PathEscape(requestID)
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	applyElasticsearchAuth(request, config)
	response, err := s.client.Do(request)
	if err != nil {
		return nil, false, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if response.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, false, fmt.Errorf("Elasticsearch returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		Found  bool           `json:"found"`
		Source map[string]any `json:"_source"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, false, errors.New("invalid Elasticsearch response")
	}
	return envelope.Source, envelope.Found, nil
}

func (s *Service) DeleteBodyAuditBefore(ctx context.Context, cutoff string) error {
	config, err := s.bodyAuditConfig()
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"query": map[string]any{
		"range": map[string]any{"createdAt": map[string]any{"lt": cutoff}},
	}})
	target := config.Endpoint + "/" + url.PathEscape(config.Index) + "/_delete_by_query?conflicts=proceed"
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	applyElasticsearchAuth(request, config)
	response, err := s.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Elasticsearch delete-by-query returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (s *Service) BodyAuditStatus() map[string]any {
	enabled, configured, state := false, false, "unconfigured"
	if raw := s.settingValue("body_audit.settings"); raw != "" {
		var settings struct {
			Enabled       bool `json:"enabled"`
			Elasticsearch struct {
				Endpoint string `json:"endpoint"`
			} `json:"elasticsearch"`
		}
		_ = json.Unmarshal([]byte(raw), &settings)
		enabled, configured = settings.Enabled, strings.TrimSpace(settings.Elasticsearch.Endpoint) != ""
	}
	if configured {
		state = "disabled"
		if enabled {
			state = "healthy"
			if s.bodyAuditFailureSince.Load() != 0 {
				state = "degraded"
			}
		}
	}
	formatTime := func(value int64) any {
		if value == 0 {
			return nil
		}
		return time.UnixMilli(value).UTC().Format(time.RFC3339Nano)
	}
	return map[string]any{
		"configured": configured, "state": state, "queueRecords": 0, "queueBytes": 0,
		"submitted": s.bodyAuditSubmitted.Load(), "queueFullDrops": s.bodyAuditQueueFullDrops.Load(),
		"writeDrops": s.bodyAuditWriteDrops.Load(), "itemDrops": s.bodyAuditWriteDrops.Load(),
		"failureSince": formatTime(s.bodyAuditFailureSince.Load()), "lastSuccessAt": formatTime(s.bodyAuditLastSuccess.Load()),
	}
}

func (s *Service) settingValue(key string) string {
	var raw string
	_ = s.store.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&raw)
	return raw
}
