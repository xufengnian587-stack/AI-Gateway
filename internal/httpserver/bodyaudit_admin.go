package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

type bodyAuditSettings struct {
	Enabled        bool `json:"enabled"`
	RequestMaxKiB  int  `json:"requestMaxKiB"`
	ResponseMaxKiB int  `json:"responseMaxKiB"`
	RetentionDays  int  `json:"retentionDays"`
	Elasticsearch  struct {
		Endpoint             string `json:"endpoint"`
		AuthMode             string `json:"authMode"`
		Username             string `json:"username"`
		Credential           string `json:"credential"`
		CredentialCiphertext string `json:"credentialCiphertext,omitempty"`
	} `json:"elasticsearch"`
}

func (s *Server) loadBodyAuditSettings() bodyAuditSettings {
	value := bodyAuditSettings{RequestMaxKiB: 1024, ResponseMaxKiB: 1024, RetentionDays: 30}
	if raw := s.setting("body_audit.settings"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &value)
	}
	return value
}

func (s *Server) bodyAuditResponse(settings bodyAuditSettings) gin.H {
	return gin.H{
		"enabled": settings.Enabled, "requestMaxKiB": settings.RequestMaxKiB,
		"responseMaxKiB": settings.ResponseMaxKiB, "retentionDays": settings.RetentionDays,
		"elasticsearch": gin.H{
			"endpoint": settings.Elasticsearch.Endpoint, "authMode": settings.Elasticsearch.AuthMode,
			"username":             settings.Elasticsearch.Username,
			"credentialConfigured": settings.Elasticsearch.CredentialCiphertext != "" || settings.Elasticsearch.Credential != "",
		},
		"status": s.gateway.BodyAuditStatus(),
	}
}

func (s *Server) handleBodyAuditSettings(c *gin.Context) {
	current := s.loadBodyAuditSettings()
	if c.Request.Method == http.MethodGet {
		c.JSON(http.StatusOK, s.bodyAuditResponse(current))
		return
	}
	var payload bodyAuditSettings
	if !bindJSON(c, &payload) {
		return
	}
	payload.Elasticsearch.Endpoint = strings.TrimRight(strings.TrimSpace(payload.Elasticsearch.Endpoint), "/")
	if payload.RequestMaxKiB < 1 || payload.RequestMaxKiB > 32768 ||
		payload.ResponseMaxKiB < 1 || payload.ResponseMaxKiB > 32768 ||
		payload.RetentionDays < 1 || payload.RetentionDays > 365 {
		fail(c, http.StatusBadRequest, "invalid_body_audit_settings", "body limits or retention are outside the supported range")
		return
	}
	parsed, err := url.Parse(payload.Elasticsearch.Endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		fail(c, http.StatusBadRequest, "invalid_body_audit_settings", "Elasticsearch endpoint must be an HTTP(S) origin")
		return
	}
	if payload.Elasticsearch.AuthMode != "apiKey" && payload.Elasticsearch.AuthMode != "basic" {
		fail(c, http.StatusBadRequest, "invalid_body_audit_settings", "authMode must be apiKey or basic")
		return
	}
	if payload.Elasticsearch.AuthMode == "basic" && strings.TrimSpace(payload.Elasticsearch.Username) == "" {
		fail(c, http.StatusBadRequest, "invalid_body_audit_settings", "username is required for basic authentication")
		return
	}
	sameConnection := current.Elasticsearch.Endpoint == payload.Elasticsearch.Endpoint &&
		current.Elasticsearch.AuthMode == payload.Elasticsearch.AuthMode &&
		current.Elasticsearch.Username == payload.Elasticsearch.Username &&
		(current.Elasticsearch.CredentialCiphertext != "" || current.Elasticsearch.Credential != "")
	if payload.Elasticsearch.Credential != "" {
		ciphertext, encryptErr := s.vault.EncryptString(payload.Elasticsearch.Credential)
		if encryptErr != nil {
			fail(c, http.StatusInternalServerError, "credential_encryption_failed", "could not encrypt Elasticsearch credential")
			return
		}
		payload.Elasticsearch.CredentialCiphertext = ciphertext
	} else if sameConnection && current.Elasticsearch.CredentialCiphertext != "" {
		payload.Elasticsearch.CredentialCiphertext = current.Elasticsearch.CredentialCiphertext
	} else if sameConnection && current.Elasticsearch.Credential != "" {
		ciphertext, encryptErr := s.vault.EncryptString(current.Elasticsearch.Credential)
		if encryptErr != nil {
			fail(c, http.StatusInternalServerError, "credential_encryption_failed", "could not encrypt Elasticsearch credential")
			return
		}
		payload.Elasticsearch.CredentialCiphertext = ciphertext
	} else {
		fail(c, http.StatusBadRequest, "invalid_body_audit_settings", "credential is required when changing the Elasticsearch connection")
		return
	}
	payload.Elasticsearch.Credential = ""
	if err := s.setSetting("body_audit.settings", payload); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not save body audit settings")
		return
	}
	c.JSON(http.StatusOK, s.bodyAuditResponse(s.loadBodyAuditSettings()))
}

func (s *Server) testBodyAudit(c *gin.Context) {
	var payload struct {
		Elasticsearch gateway.BodyAuditProbeConfig `json:"elasticsearch"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	current := s.loadBodyAuditSettings()
	sameConnection := current.Elasticsearch.Endpoint == strings.TrimRight(payload.Elasticsearch.Endpoint, "/") &&
		current.Elasticsearch.AuthMode == payload.Elasticsearch.AuthMode &&
		current.Elasticsearch.Username == payload.Elasticsearch.Username &&
		payload.Elasticsearch.Credential == ""
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	var override *gateway.BodyAuditProbeConfig
	if !sameConnection {
		override = &payload.Elasticsearch
	}
	state, version, err := s.gateway.TestBodyAudit(ctx, override)
	if err != nil {
		fail(c, http.StatusBadGateway, "body_audit_test_failed", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"state": state, "version": version})
}

func (s *Server) getBodyAudit(c *gin.Context, export bool, administratorID ...int64) {
	requestID := c.Param("requestID")
	action := "view"
	if export {
		action = "export"
	}
	adminID := int64(0)
	if len(administratorID) > 0 {
		adminID = administratorID[0]
	}
	record := func(result string) {
		_, _ = s.store.Exec(`INSERT INTO body_audit_access_events
			(administrator_id, request_id, action, result, occurred_at) VALUES (?, ?, ?, ?, ?)`,
			adminID, requestID, action, result, nowRFC3339())
	}
	if s.loadBodyAuditSettings().Elasticsearch.Endpoint == "" {
		record("not_configured")
		fail(c, http.StatusConflict, "body_audit_not_configured", "configure Elasticsearch before viewing body audits")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	document, found, err := s.gateway.GetBodyAudit(ctx, requestID)
	if err != nil {
		record("failed")
		fail(c, http.StatusBadGateway, "body_audit_unavailable", err.Error())
		return
	}
	if !found {
		record("not_found")
		fail(c, http.StatusNotFound, "body_audit_not_found", "body audit record not found")
		return
	}
	record("success")
	if export {
		raw, _ := json.Marshal(document)
		c.Header("Content-Disposition", `attachment; filename="body-audit-`+requestID+`.json"`)
		c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
		return
	}
	c.JSON(http.StatusOK, document)
}
