package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
)

func (s *Server) enterpriseSourcesView(c *gin.Context) {
	items := make([]gin.H, 0, len(enterpriseProviders))
	for _, provider := range enterpriseProviders {
		items = append(items, s.enterpriseSourceView(s.loadEnterpriseSource(provider)))
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) enterpriseSourceView(source enterpriseSource) gin.H {
	config := source.Config
	if config.RedirectURI == "" && source.ConfigRaw == "" {
		config = defaultEnterpriseConfig()
	}
	return gin.H{
		"provider": source.Provider, "enabled": source.Enabled, "defaultUserGroupId": source.DefaultUserGroupID,
		"version": source.Version, "secretConfigured": source.SecretCiphertext != "",
		"allowSecretReveal": source.AllowSecretReveal, "config": config,
	}
}

func (s *Server) enterpriseAdminAction(c *gin.Context) {
	provider := c.Param("provider")
	if !validEnterpriseProvider(provider) {
		fail(c, http.StatusNotFound, "enterprise_provider_not_found", "enterprise authentication provider not found")
		return
	}
	switch {
	case strings.HasSuffix(c.FullPath(), "/secret"):
		s.revealEnterpriseSecret(c, provider)
	case strings.HasSuffix(c.FullPath(), "/test"):
		s.testEnterpriseProvider(c, provider)
	default:
		s.saveEnterpriseProvider(c, provider)
	}
}

func (s *Server) saveEnterpriseProvider(c *gin.Context, provider string) {
	var payload struct {
		Enabled            bool             `json:"enabled"`
		DefaultUserGroupID int64            `json:"defaultUserGroupId"`
		Version            int64            `json:"version"`
		Secret             string           `json:"secret"`
		PublicBase         string           `json:"publicBase"`
		AllowSecretReveal  bool             `json:"allowSecretReveal"`
		Config             enterpriseConfig `json:"config"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	current := s.loadEnterpriseSource(provider)
	if payload.DefaultUserGroupID <= 0 {
		_ = s.store.QueryRow("SELECT id FROM user_groups WHERE is_default = 1 LIMIT 1").Scan(&payload.DefaultUserGroupID)
	}
	var groupCount int
	_ = s.store.QueryRow("SELECT COUNT(*) FROM user_groups WHERE id = ? AND enabled = 1", payload.DefaultUserGroupID).Scan(&groupCount)
	if groupCount == 0 {
		fail(c, http.StatusBadRequest, "invalid_default_user_group", "default user group does not exist or is disabled")
		return
	}
	if payload.Config.RedirectURI == "" && strings.TrimSpace(payload.PublicBase) != "" {
		base := strings.TrimRight(strings.TrimSpace(payload.PublicBase), "/")
		payload.Config.RedirectURI = base + "/api/v1/auth/enterprise/" + provider + "/callback"
	}
	if message := validateEnterpriseConfig(provider, payload.Config); message != "" {
		fail(c, http.StatusBadRequest, "invalid_enterprise_config", message)
		return
	}
	ciphertext := current.SecretCiphertext
	if payload.Secret != "" {
		value, err := s.vault.EncryptString(payload.Secret)
		if err != nil {
			fail(c, http.StatusInternalServerError, "secret_encryption_failed", "could not encrypt provider secret")
			return
		}
		ciphertext = value
	}
	if payload.Enabled && ciphertext == "" {
		fail(c, http.StatusBadRequest, "enterprise_secret_required", "provider secret is required before enabling")
		return
	}
	configRaw, _ := json.Marshal(payload.Config)
	now := nowRFC3339()
	namespace := provider
	version := current.Version + 1
	if current.ID == 0 {
		if version < 1 {
			version = 1
		}
		_, _ = s.store.Exec(`INSERT INTO enterprise_auth_sources
			(provider, enabled, default_user_group_id, version, namespace, configuration, secret_ciphertext,
			 allow_secret_reveal, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			provider, boolInt(payload.Enabled), payload.DefaultUserGroupID, version, namespace, string(configRaw),
			ciphertext, boolInt(payload.AllowSecretReveal), now, now)
	} else {
		_, _ = s.store.Exec(`UPDATE enterprise_auth_sources SET enabled = ?, default_user_group_id = ?, version = ?,
			configuration = ?, secret_ciphertext = ?, allow_secret_reveal = ?, updated_at = ? WHERE provider = ?`,
			boolInt(payload.Enabled), payload.DefaultUserGroupID, version, string(configRaw), ciphertext,
			boolInt(payload.AllowSecretReveal), now, provider)
	}
	saved := s.loadEnterpriseSource(provider)
	c.JSON(http.StatusOK, s.enterpriseSourceView(saved))
}

func validateEnterpriseConfig(provider string, config enterpriseConfig) string {
	required := func(fields ...string) string {
		for _, field := range fields {
			if strings.TrimSpace(field) == "" {
				return "a required provider configuration field is empty"
			}
		}
		return ""
	}
	switch provider {
	case "ldap":
		if message := required(config.LDAPURL, config.BaseDN, config.UserFilter, config.UsernameAttribute); message != "" {
			return message
		}
		if parsed, err := url.Parse(config.LDAPURL); err != nil || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") || parsed.Host == "" {
			return "ldapUrl must use ldap:// or ldaps://"
		}
	case "oidc":
		if message := required(config.ClientID, config.Issuer); message != "" {
			return message
		}
		if parsed, err := url.Parse(config.Issuer); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return "issuer must be an HTTP(S) URL"
		}
	case "cas":
		if message := required(config.CASServerURL); message != "" {
			return message
		}
	default:
		if message := required(config.ClientID, config.TenantID); message != "" {
			return message
		}
	}
	if config.RedirectURI != "" {
		if parsed, err := url.Parse(config.RedirectURI); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return "redirectUri must be an HTTP(S) URL"
		}
	}
	return ""
}

func (s *Server) revealEnterpriseSecret(c *gin.Context, provider string) {
	var payload struct {
		Version int64 `json:"version"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	source := s.loadEnterpriseSource(provider)
	if !source.Enabled || payload.Version != source.Version || !source.AllowSecretReveal || source.SecretCiphertext == "" {
		fail(c, http.StatusConflict, "enterprise_secret_unavailable", "provider secret cannot be revealed for this version")
		return
	}
	secret := s.enterpriseSecret(source)
	if secret == "" {
		fail(c, http.StatusInternalServerError, "enterprise_secret_unreadable", "provider secret could not be decrypted")
		return
	}
	c.JSON(http.StatusOK, gin.H{"secret": secret})
}

func (s *Server) testEnterpriseProvider(c *gin.Context, provider string) {
	source := s.loadEnterpriseSource(provider)
	if source.SecretCiphertext == "" {
		fail(c, http.StatusConflict, "enterprise_provider_not_configured", "provider configuration is incomplete")
		return
	}
	stage := map[string]string{"oidc": "oidc_discovery", "ldap": "ldap_service_bind",
		"cas": "cas_service_validation", "dingtalk": "platform_credentials", "feishu": "platform_credentials",
		"wecom": "platform_credentials"}[provider]
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	if err := s.validateEnterpriseConnection(ctx, source); err != nil {
		fail(c, http.StatusBadGateway, "enterprise_connection_test_failed", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"stage": stage})
}

func (s *Server) validateEnterpriseConnection(ctx context.Context, source enterpriseSource) error {
	secret := enterpriseSecretValue(s.enterpriseSecret(source))
	if source.Provider == "ldap" {
		conn, err := s.ldapConnect(source.Config)
		if err != nil {
			return err
		}
		defer conn.Close()
		return conn.Bind(source.Config.BindDN, secret)
	}
	if source.Provider == "oidc" {
		_, err := oidc.NewProvider(ctx, source.Config.Issuer)
		return err
	}
	if source.Provider == "cas" {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			strings.TrimRight(source.Config.CASServerURL, "/")+"/login?service="+
				url.QueryEscape(firstNonEmptyString(source.Config.RedirectURI, "http://localhost")), nil)
		if err != nil {
			return err
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.StatusCode >= 400 {
			return fmt.Errorf("CAS server returned HTTP %d", response.StatusCode)
		}
		return nil
	}
	return s.testPlatformCredentials(ctx, source, secret)
}
