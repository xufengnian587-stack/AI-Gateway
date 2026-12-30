package httpserver

import (
	"database/sql"
	"encoding/json"
	"strings"
)

var enterpriseProviders = []string{"dingtalk", "feishu", "wecom", "ldap", "oidc", "cas"}

type enterpriseConfig struct {
	ClientID          string `json:"clientId"`
	TenantID          string `json:"tenantId"`
	Issuer            string `json:"issuer"`
	RedirectURI       string `json:"redirectUri"`
	LDAPURL           string `json:"ldapUrl"`
	LDAPStartTLS      bool   `json:"ldapStartTls,omitempty"`
	BaseDN            string `json:"baseDn"`
	BindDN            string `json:"bindDn"`
	UserFilter        string `json:"userFilter"`
	UsernameAttribute string `json:"usernameAttribute"`
	SubjectAttribute  string `json:"subjectAttribute"`
	TrustedCA         string `json:"trustedCa"`
	CASServerURL      string `json:"casServerUrl,omitempty"`
	CASVersion        int    `json:"casVersion,omitempty"`
}

type enterpriseSource struct {
	ID                 int64
	Provider           string
	Enabled            bool
	DefaultUserGroupID int64
	Version            int64
	Namespace          string
	Config             enterpriseConfig
	ConfigRaw          string
	SecretCiphertext   string
	AllowSecretReveal  bool
	CreatedAt          string
	UpdatedAt          string
}

func defaultEnterpriseConfig() enterpriseConfig {
	return enterpriseConfig{}
}

func (s *Server) loadEnterpriseSource(provider string) enterpriseSource {
	source := enterpriseSource{Provider: provider, Config: defaultEnterpriseConfig(), Namespace: provider}
	var enabled, allowReveal int
	var configRaw, ciphertext string
	err := s.store.QueryRow(`SELECT id, enabled, default_user_group_id, version, namespace, configuration,
		secret_ciphertext, allow_secret_reveal, created_at, updated_at FROM enterprise_auth_sources WHERE provider = ?`, provider).
		Scan(&source.ID, &enabled, &source.DefaultUserGroupID, &source.Version, &source.Namespace, &configRaw,
			&ciphertext, &allowReveal, &source.CreatedAt, &source.UpdatedAt)
	if err != nil {
		return source
	}
	source.Enabled, source.AllowSecretReveal = enabled != 0, allowReveal != 0
	source.ConfigRaw, source.SecretCiphertext = configRaw, ciphertext
	_ = json.Unmarshal([]byte(configRaw), &source.Config)
	return source
}

func (s *Server) enterpriseSecret(source enterpriseSource) string {
	if source.SecretCiphertext == "" {
		return ""
	}
	plain, err := s.vault.DecryptString(source.SecretCiphertext)
	if err != nil {
		return ""
	}
	return plain
}

func enterpriseDisplayName(provider string) string {
	switch provider {
	case "dingtalk":
		return "DingTalk"
	case "feishu":
		return "Feishu"
	case "wecom":
		return "WeCom"
	case "ldap":
		return "LDAP"
	case "oidc":
		return "OpenID Connect"
	case "cas":
		return "CAS"
	default:
		return provider
	}
}

func validEnterpriseProvider(provider string) bool {
	for _, value := range enterpriseProviders {
		if value == provider {
			return true
		}
	}
	return false
}

func enterpriseSecretValue(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ""
	}
	var object map[string]any
	if json.Unmarshal([]byte(secret), &object) == nil {
		for _, key := range []string{"password", "credential", "secret", "bindPassword", "clientSecret", "appSecret"} {
			if value, ok := object[key].(string); ok && value != "" {
				return value
			}
		}
	}
	return secret
}

func nullableEnterpriseString(value sql.NullString) any {
	if value.Valid && value.String != "" {
		return value.String
	}
	return nil
}
