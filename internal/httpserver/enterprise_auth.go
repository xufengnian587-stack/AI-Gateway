package httpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/go-ldap/ldap/v3"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"golang.org/x/oauth2"
)

const (
	enterpriseStateCookie  = "ai_gateway_enterprise_state"
	enterpriseResultCookie = "ai_gateway_enterprise_result"
)

type enterpriseFlowState struct {
	Provider string `json:"provider"`
	Purpose  string `json:"purpose"`
	State    string `json:"state"`
	Nonce    string `json:"nonce,omitempty"`
	Verifier string `json:"verifier,omitempty"`
	Redirect string `json:"redirect"`
	UserID   int64  `json:"userId,omitempty"`
	Expires  int64  `json:"expires"`
}

type enterpriseLoginResult struct {
	Purpose  string `json:"purpose"`
	Status   string `json:"status"`
	Redirect string `json:"redirect"`
	Expires  int64  `json:"expires"`
}

type enterpriseIdentity struct {
	Subject     string
	Username    string
	DisplayName string
}

func (s *Server) handleEnterpriseAction(c *gin.Context) {
	route := c.FullPath()
	switch route {
	case "/api/v1/auth/enterprise/providers":
		s.enterpriseProviders(c)
	case "/api/v1/auth/enterprise/bindings":
		s.enterpriseBindings(c)
	case "/api/v1/auth/enterprise/ldap/login":
		s.handleLDAPLogin(c)
	case "/api/v1/auth/enterprise/ldap/bind":
		s.handleLDAPBind(c)
	case "/api/v1/auth/enterprise/complete":
		s.enterpriseComplete(c)
	case "/api/v1/auth/enterprise/account":
		s.enterpriseSwitchAccount(c)
	case "/api/v1/auth/enterprise/:provider/callback":
		s.enterpriseCallback(c, c.Param("provider"))
	case "/api/v1/auth/enterprise/:provider/start":
		s.enterpriseStart(c, c.Param("provider"), "login")
	case "/api/v1/auth/enterprise/:provider/bind":
		s.enterpriseStart(c, c.Param("provider"), "bind")
	case "/api/v1/auth/enterprise/:provider/unbind":
		s.enterpriseUnbind(c, c.Param("provider"))
	case "/api/v1/auth/enterprise/:provider/password/start":
		s.enterpriseStart(c, c.Param("provider"), "password")
	case "/api/v1/auth/enterprise/ldap/password/start":
		s.handleLDAPPasswordStart(c)
	case "/api/v1/auth/enterprise/password":
		s.enterprisePasswordComplete(c)
	default:
		fail(c, http.StatusNotFound, "enterprise_route_not_found", "enterprise authentication route not found")
	}
}

func (s *Server) enterpriseProviders(c *gin.Context) {
	items := make([]gin.H, 0)
	for _, provider := range enterpriseProviders {
		source := s.loadEnterpriseSource(provider)
		if source.Enabled {
			items = append(items, gin.H{"provider": provider, "displayName": enterpriseDisplayName(provider)})
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) enterpriseBindings(c *gin.Context) {
	identity := s.optionalBrowserIdentity(c)
	items := make([]gin.H, 0)
	bound := map[string]bool{}
	if identity != nil {
		rows, _ := s.store.Query(`SELECT s.provider, i.created_at FROM external_identities i
			JOIN enterprise_auth_sources s ON s.id = i.source_id WHERE i.user_id = ? ORDER BY i.id`, identity.User.ID)
		if rows != nil {
			for rows.Next() {
				var provider, boundAt string
				if rows.Scan(&provider, &boundAt) == nil && validEnterpriseProvider(provider) {
					if bound[provider] {
						continue
					}
					bound[provider] = true
					items = append(items, gin.H{"provider": provider, "displayName": enterpriseDisplayName(provider), "boundAt": boundAt})
				}
			}
			_ = rows.Close()
		}
	}
	available := make([]gin.H, 0)
	for _, provider := range enterpriseProviders {
		source := s.loadEnterpriseSource(provider)
		if source.Enabled && !bound[provider] {
			available = append(available, gin.H{"provider": provider})
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "available": available})
}

func (s *Server) optionalBrowserIdentity(c *gin.Context) *Identity {
	token, err := c.Cookie(auth.SessionCookieName)
	if err != nil || token == "" {
		return nil
	}
	session, err := auth.FindSessionWithIdleTimeout(s.store, token, time.Now().UTC(), s.sessionIdleTimeout())
	if err != nil {
		return nil
	}
	user, err := auth.FindUserByID(s.store, session.UserID)
	if err != nil || user.Disabled {
		return nil
	}
	return &Identity{User: user, Session: session}
}

func (s *Server) ldapConnect(config enterpriseConfig) (*ldap.Conn, error) {
	parsed, err := url.Parse(config.LDAPURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("invalid LDAP URL")
	}
	serverName := parsed.Hostname()
	tlsConfig := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(config.TrustedCA) != "" {
		pool := x509.NewCertPool()
		if ok := pool.AppendCertsFromPEM([]byte(config.TrustedCA)); !ok {
			return nil, errors.New("trustedCa does not contain a valid PEM certificate")
		}
		tlsConfig.RootCAs = pool
	}
	options := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second})}
	if parsed.Scheme == "ldaps" {
		options = append(options, ldap.DialWithTLSConfig(tlsConfig))
	}
	conn, err := ldap.DialURL(config.LDAPURL, options...)
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(10 * time.Second)
	if parsed.Scheme == "ldap" && config.LDAPStartTLS {
		if err := conn.StartTLS(tlsConfig); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func (s *Server) ldapAuthenticate(source enterpriseSource, username, password string) (enterpriseIdentity, error) {
	config := source.Config
	conn, err := s.ldapConnect(config)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	defer conn.Close()
	secret := enterpriseSecretValue(s.enterpriseSecret(source))
	if config.BindDN != "" {
		if err := conn.Bind(config.BindDN, secret); err != nil {
			return enterpriseIdentity{}, fmt.Errorf("LDAP service bind failed: %w", err)
		}
	}
	escaped := ldap.EscapeFilter(username)
	filter := config.UserFilter
	replaced := false
	for _, placeholder := range []string{`{0}`, `{username}`, `{user}`, `%s`, `{{username}}`} {
		if strings.Contains(filter, placeholder) {
			filter = strings.ReplaceAll(filter, placeholder, escaped)
			replaced = true
		}
	}
	if !replaced {
		filter = "(&(" + strings.Trim(filter, "()") + ")(" + firstNonEmptyString(config.UsernameAttribute, "uid") + "=" + escaped + "))"
	}
	attributes := uniqueStrings([]string{firstNonEmptyString(config.UsernameAttribute, "uid"),
		firstNonEmptyString(config.SubjectAttribute, "entryUUID"), "displayName", "cn"})
	request := ldap.NewSearchRequest(config.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, 10, false, filter, attributes, nil)
	result, err := conn.Search(request)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	if len(result.Entries) != 1 {
		return enterpriseIdentity{}, errors.New("LDAP user was not found or is ambiguous")
	}
	entry := result.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return enterpriseIdentity{}, errors.New("invalid LDAP username or password")
	}
	usernameValue := entry.GetAttributeValue(firstNonEmptyString(config.UsernameAttribute, "uid"))
	subjectValue := entry.GetAttributeValue(config.SubjectAttribute)
	if subjectValue == "" {
		subjectValue = entry.DN
	}
	display := entry.GetAttributeValue("displayName")
	if display == "" {
		display = firstNonEmptyString(entry.GetAttributeValue("cn"), usernameValue, subjectValue)
	}
	if usernameValue == "" {
		usernameValue = subjectValue
	}
	return enterpriseIdentity{Subject: subjectValue, Username: usernameValue, DisplayName: display}, nil
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func (s *Server) handleLDAPLogin(c *gin.Context) {
	source := s.loadEnterpriseSource("ldap")
	if !source.Enabled || source.SecretCiphertext == "" {
		fail(c, http.StatusConflict, "ldap_not_configured", "LDAP authentication is not enabled")
		return
	}
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	identity, err := s.ldapAuthenticate(source, strings.TrimSpace(payload.Username), payload.Password)
	if err != nil {
		fail(c, http.StatusUnauthorized, "invalid_enterprise_credentials", "invalid LDAP username or password")
		return
	}
	user, err := s.ensureExternalUser(source, "ldap", identity)
	if err != nil {
		fail(c, http.StatusConflict, "enterprise_account_provision_failed", err.Error())
		return
	}
	status, err := s.beginMFAOrLogin(c, user)
	if err != nil {
		fail(c, http.StatusInternalServerError, "session_create_failed", "could not create login session")
		return
	}
	c.SetCookie(auth.LoginCSRFCookie, "", -1, "/", "", s.cfg.Security.SecureCookies, false)
	c.JSON(http.StatusOK, gin.H{"purpose": "login", "mfa": status})
}

func (s *Server) ensureExternalUser(source enterpriseSource, namespace string, identity enterpriseIdentity) (*auth.User, error) {
	var userID int64
	err := s.store.QueryRow(`SELECT user_id FROM external_identities WHERE source_id = ? AND namespace = ? AND subject = ?`,
		source.ID, namespace, identity.Subject).Scan(&userID)
	if err == nil {
		return auth.FindUserByID(s.store, userID)
	}
	preferred := sanitizeEnterpriseUsername(identity.Username)
	if preferred == "" {
		preferred = source.Provider + "-user"
	}
	candidate := preferred
	for suffix := 0; suffix < 1000; suffix++ {
		var exists int
		_ = s.store.QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", candidate).Scan(&exists)
		if exists == 0 {
			break
		}
		candidate = preferred + "@" + source.Provider
		if suffix > 0 {
			candidate += fmt.Sprintf("-%d", suffix)
		}
	}
	randomPassword, _ := auth.RandomToken(24)
	hash, _ := auth.HashPassword(randomPassword)
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO users
		(username, password_hash, role, user_group_id, note, token_usage_baseline, must_change_password,
		 disabled, failed_login_count, created_at, updated_at)
		VALUES (?, ?, 'user', ?, ?, 0, 0, 0, 0, ?, ?)`,
		candidate, hash, source.DefaultUserGroupID, "Enterprise identity: "+source.Provider, now, now)
	if err != nil {
		return nil, err
	}
	userID, _ = result.LastInsertId()
	displayName := identity.DisplayName
	if len([]rune(displayName)) > 255 {
		displayName = string([]rune(displayName)[:255])
	}
	_, err = s.store.Exec(`INSERT INTO external_identities
		(user_id, source_id, namespace, subject, display_name, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, source.ID, namespace, identity.Subject, displayName, now)
	if err != nil {
		var linkedID int64
		if s.store.QueryRow("SELECT user_id FROM external_identities WHERE source_id = ? AND namespace = ? AND subject = ?",
			source.ID, namespace, identity.Subject).Scan(&linkedID) != nil {
			return nil, err
		}
		userID = linkedID
	}
	return auth.FindUserByID(s.store, userID)
}

func sanitizeEnterpriseUsername(value string) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' ||
			strings.ContainsRune("._-@", char) {
			builder.WriteRune(char)
		}
	}
	result := strings.TrimSpace(builder.String())
	if len([]rune(result)) > 48 {
		result = string([]rune(result)[:48])
	}
	return result
}

func (s *Server) linkEnterpriseIdentity(userID, sourceID int64, namespace, subject, displayName string) error {
	var existingUser int64
	err := s.store.QueryRow("SELECT user_id FROM external_identities WHERE source_id = ? AND namespace = ? AND subject = ?",
		sourceID, namespace, subject).Scan(&existingUser)
	if err == nil {
		if existingUser != userID {
			return errors.New("this enterprise identity is already bound to another account")
		}
		return nil
	}
	var existingSource int64
	_ = s.store.QueryRow("SELECT source_id FROM external_identities WHERE user_id = ? AND source_id = ? LIMIT 1", userID, sourceID).Scan(&existingSource)
	if existingSource != 0 {
		_, err = s.store.Exec(`UPDATE external_identities SET namespace = ?, subject = ?, display_name = ? WHERE user_id = ? AND source_id = ?`,
			namespace, subject, displayName, userID, sourceID)
		return err
	}
	_, err = s.store.Exec(`INSERT INTO external_identities
		(user_id, source_id, namespace, subject, display_name, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, sourceID, namespace, subject, displayName, nowRFC3339())
	return err
}

func (s *Server) handleLDAPBind(c *gin.Context) {
	identity := s.optionalBrowserIdentity(c)
	if identity == nil {
		fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	source := s.loadEnterpriseSource("ldap")
	if !source.Enabled || source.SecretCiphertext == "" {
		fail(c, http.StatusConflict, "ldap_not_configured", "LDAP authentication is not enabled")
		return
	}
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	external, err := s.ldapAuthenticate(source, strings.TrimSpace(payload.Username), payload.Password)
	if err != nil {
		fail(c, http.StatusUnauthorized, "invalid_enterprise_credentials", "invalid LDAP username or password")
		return
	}
	if err := s.linkEnterpriseIdentity(identity.User.ID, source.ID, "ldap", external.Subject, external.DisplayName); err != nil {
		fail(c, http.StatusConflict, "enterprise_identity_conflict", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"purpose": "bind"})
}

func (s *Server) handleLDAPPasswordStart(c *gin.Context) {
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	source := s.loadEnterpriseSource("ldap")
	if _, err := s.ldapAuthenticate(source, payload.Username, payload.Password); err != nil {
		fail(c, http.StatusUnauthorized, "invalid_enterprise_credentials", "invalid LDAP username or password")
		return
	}
	c.JSON(http.StatusOK, gin.H{"purpose": "password"})
}

func (s *Server) enterpriseStart(c *gin.Context, provider, purpose string) {
	source := s.loadEnterpriseSource(provider)
	if !source.Enabled || source.SecretCiphertext == "" {
		fail(c, http.StatusConflict, "enterprise_provider_not_configured", "enterprise provider is not enabled")
		return
	}
	if provider == "ldap" {
		fail(c, http.StatusBadRequest, "ldap_direct_login_required", "LDAP uses the direct login endpoint")
		return
	}
	var userID int64
	if purpose == "bind" || purpose == "password" {
		identity := s.optionalBrowserIdentity(c)
		if identity == nil {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		userID = identity.User.ID
	}
	stateToken, _ := auth.RandomToken(24)
	flow := enterpriseFlowState{Provider: provider, Purpose: purpose, State: stateToken,
		Redirect: redirectOrDefault(source.Config.RedirectURI, c, provider), UserID: userID,
		Expires: time.Now().Add(10 * time.Minute).Unix()}
	secret := enterpriseSecretValue(s.enterpriseSecret(source))
	authorizationURL := ""
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	switch provider {
	case "oidc":
		providerInfo, err := oidc.NewProvider(ctx, source.Config.Issuer)
		if err != nil {
			fail(c, http.StatusBadGateway, "oidc_discovery_failed", err.Error())
			return
		}
		flow.Nonce, _ = auth.RandomToken(24)
		flow.Verifier = oauth2.GenerateVerifier()
		oauthConfig := oauth2.Config{ClientID: source.Config.ClientID, ClientSecret: secret,
			Endpoint: providerInfo.Endpoint(), RedirectURL: flow.Redirect,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
		authorizationURL = oauthConfig.AuthCodeURL(flow.State, oidc.Nonce(flow.Nonce), oauth2.S256ChallengeOption(flow.Verifier))
	case "cas":
		authorizationURL = strings.TrimRight(source.Config.CASServerURL, "/") + "/login?service=" + url.QueryEscape(flow.Redirect)
	case "dingtalk":
		authorizationURL = "https://login.dingtalk.com/oauth2/auth?" + url.Values{
			"redirect_uri": {flow.Redirect}, "response_type": {"code"}, "client_id": {source.Config.ClientID},
			"scope": {"openid"}, "state": {flow.State}, "prompt": {"consent"},
		}.Encode()
	case "feishu":
		authorizationURL = "https://accounts.feishu.cn/open-apis/authen/v1/authorize?" + url.Values{
			"app_id": {source.Config.ClientID}, "redirect_uri": {flow.Redirect}, "state": {flow.State},
		}.Encode()
	case "wecom":
		authorizationURL = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect?" + url.Values{
			"appid": {source.Config.ClientID}, "agentid": {source.Config.TenantID},
			"redirect_uri": {flow.Redirect}, "state": {flow.State},
		}.Encode()
	}
	if err := s.setEncryptedCookie(c, enterpriseStateCookie, "/api/v1/auth/enterprise", 600, flow); err != nil {
		fail(c, http.StatusInternalServerError, "enterprise_state_failed", "could not create authentication state")
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizationUrl": authorizationURL})
}

func redirectOrDefault(configured string, c *gin.Context, provider string) string {
	if strings.TrimSpace(configured) != "" {
		return configured
	}
	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}
	if forwarded := strings.TrimSpace(strings.Split(c.GetHeader("X-Forwarded-Proto"), ",")[0]); forwarded == "https" {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host + "/api/v1/auth/enterprise/" + provider + "/callback"
}

func (s *Server) setEncryptedCookie(c *gin.Context, name, path string, maxAge int, value any) error {
	raw, _ := json.Marshal(value)
	encrypted, err := s.vault.EncryptString(string(raw))
	if err != nil {
		return err
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(name, encrypted, maxAge, path, "", s.cfg.Security.SecureCookies, true)
	return nil
}

func (s *Server) readEncryptedCookie(c *gin.Context, name string, target any) error {
	value, err := c.Cookie(name)
	if err != nil || value == "" {
		return errors.New("cookie is missing")
	}
	plain, err := s.vault.DecryptString(value)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(plain), target)
}

func (s *Server) enterpriseCallback(c *gin.Context, provider string) {
	source := s.loadEnterpriseSource(provider)
	var flow enterpriseFlowState
	if source.ID == 0 || s.readEncryptedCookie(c, enterpriseStateCookie, &flow) != nil ||
		flow.Provider != provider || flow.Expires < time.Now().Unix() ||
		c.Query("state") != "" && c.Query("state") != flow.State {
		s.enterpriseCallbackError(c, "invalid_authentication_state")
		return
	}
	c.SetCookie(enterpriseStateCookie, "", -1, "/api/v1/auth/enterprise", "", s.cfg.Security.SecureCookies, true)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	external, err := s.exchangeEnterpriseIdentity(ctx, source, flow, c)
	if err != nil {
		s.enterpriseCallbackError(c, "identity_exchange_failed")
		return
	}
	namespace := provider
	if flow.Purpose == "bind" {
		if flow.UserID <= 0 {
			s.enterpriseCallbackError(c, "unauthenticated")
			return
		}
		if err := s.linkEnterpriseIdentity(flow.UserID, source.ID, namespace, external.Subject, external.DisplayName); err != nil {
			s.enterpriseCallbackError(c, "identity_conflict")
			return
		}
		s.setEnterpriseResult(c, enterpriseLoginResult{Purpose: "bind", Status: "authenticated", Redirect: flow.Redirect,
			Expires: time.Now().Add(5 * time.Minute).Unix()})
		c.Redirect(http.StatusSeeOther, "/auth/enterprise/callback?enterprise=complete")
		return
	}
	user, err := s.ensureExternalUser(source, namespace, external)
	if err != nil {
		s.enterpriseCallbackError(c, "account_provision_failed")
		return
	}
	status, err := s.beginMFAOrLogin(c, user)
	if err != nil {
		s.enterpriseCallbackError(c, "session_create_failed")
		return
	}
	s.setEnterpriseResult(c, enterpriseLoginResult{Purpose: flow.Purpose, Status: status, Redirect: flow.Redirect,
		Expires: time.Now().Add(5 * time.Minute).Unix()})
	c.Redirect(http.StatusSeeOther, "/auth/enterprise/callback?enterprise=complete")
}

func (s *Server) enterpriseCallbackError(c *gin.Context, code string) {
	c.Redirect(http.StatusSeeOther, "/auth/enterprise/callback?enterpriseError="+url.QueryEscape(code))
}

func (s *Server) setEnterpriseResult(c *gin.Context, result enterpriseLoginResult) {
	_ = s.setEncryptedCookie(c, enterpriseResultCookie, "/", 300, result)
}

func (s *Server) enterpriseComplete(c *gin.Context) {
	var result enterpriseLoginResult
	if err := s.readEncryptedCookie(c, enterpriseResultCookie, &result); err != nil || result.Expires < time.Now().Unix() {
		fail(c, http.StatusConflict, "enterprise_flow_missing", "enterprise login flow has expired")
		return
	}
	c.SetCookie(enterpriseResultCookie, "", -1, "/", "", s.cfg.Security.SecureCookies, true)
	switch result.Purpose {
	case "bind":
		c.JSON(http.StatusOK, gin.H{"purpose": "bind"})
	case "login", "password":
		c.JSON(http.StatusOK, gin.H{"purpose": "login", "mfa": result.Status})
	default:
		c.JSON(http.StatusOK, gin.H{"purpose": "login", "mfa": result.Status})
	}
}

func (s *Server) enterpriseUnbind(c *gin.Context, provider string) {
	identity := s.optionalBrowserIdentity(c)
	if identity == nil {
		fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	source := s.loadEnterpriseSource(provider)
	if source.ID == 0 {
		fail(c, http.StatusNotFound, "enterprise_provider_not_found", "enterprise provider not found")
		return
	}
	_, _ = s.store.Exec("DELETE FROM external_identities WHERE user_id = ? AND source_id = ?", identity.User.ID, source.ID)
	c.Status(http.StatusNoContent)
}

func (s *Server) enterpriseSwitchAccount(c *gin.Context) {
	var result enterpriseLoginResult
	if err := s.readEncryptedCookie(c, enterpriseResultCookie, &result); err != nil || result.Expires < time.Now().Unix() {
		fail(c, http.StatusConflict, "enterprise_flow_missing", "enterprise login flow has expired")
		return
	}
	var payload struct {
		Username string `json:"username"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	user, err := auth.FindUserByUsername(s.store, strings.TrimSpace(payload.Username))
	if err != nil || user.Disabled {
		fail(c, http.StatusUnauthorized, "invalid_enterprise_account", "enterprise account is unavailable")
		return
	}
	status, err := s.beginMFAOrLogin(c, user)
	if err != nil {
		fail(c, http.StatusInternalServerError, "session_create_failed", "could not create login session")
		return
	}
	result.Status = status
	s.setEnterpriseResult(c, result)
	c.JSON(http.StatusOK, gin.H{"purpose": "login", "mfa": status})
}

func (s *Server) enterprisePasswordComplete(c *gin.Context) {
	var result enterpriseLoginResult
	if err := s.readEncryptedCookie(c, enterpriseResultCookie, &result); err != nil {
		fail(c, http.StatusConflict, "enterprise_flow_missing", "enterprise login flow has expired")
		return
	}
	var payload struct {
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	fail(c, http.StatusConflict, "enterprise_password_change_not_available", "enterprise password completion is not required for this login")
	_ = payload
}

func (s *Server) exchangeEnterpriseIdentity(ctx context.Context, source enterpriseSource, flow enterpriseFlowState, c *gin.Context) (enterpriseIdentity, error) {
	secret := enterpriseSecretValue(s.enterpriseSecret(source))
	switch source.Provider {
	case "oidc":
		provider, err := oidc.NewProvider(ctx, source.Config.Issuer)
		if err != nil {
			return enterpriseIdentity{}, err
		}
		oauthConfig := oauth2.Config{ClientID: source.Config.ClientID, ClientSecret: secret,
			Endpoint: provider.Endpoint(), RedirectURL: flow.Redirect,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
		token, err := oauthConfig.Exchange(ctx, c.Query("code"), oauth2.VerifierOption(flow.Verifier))
		if err != nil {
			return enterpriseIdentity{}, err
		}
		rawIDToken, ok := token.Extra("id_token").(string)
		if !ok {
			return enterpriseIdentity{}, errors.New("OIDC token response has no id_token")
		}
		idToken, err := provider.Verifier(&oidc.Config{ClientID: source.Config.ClientID}).Verify(ctx, rawIDToken)
		if err != nil {
			return enterpriseIdentity{}, err
		}
		if flow.Nonce != "" && idToken.Nonce != flow.Nonce {
			return enterpriseIdentity{}, errors.New("OIDC nonce mismatch")
		}
		var claims struct {
			Subject           string `json:"sub"`
			PreferredUsername string `json:"preferred_username"`
			Username          string `json:"username"`
			Name              string `json:"name"`
			Email             string `json:"email"`
		}
		if err := idToken.Claims(&claims); err != nil {
			return enterpriseIdentity{}, err
		}
		allClaims := map[string]any{}
		_ = idToken.Claims(&allClaims)
		configuredUsername, _ := allClaims[source.Config.UsernameAttribute].(string)
		return enterpriseIdentity{Subject: claims.Subject,
			Username:    firstNonEmptyString(configuredUsername, claims.PreferredUsername, claims.Username, claims.Email, claims.Subject),
			DisplayName: firstNonEmptyString(claims.Name, claims.PreferredUsername, claims.Email, claims.Subject)}, nil
	case "cas":
		return s.validateCASTicket(ctx, source, flow.Redirect, c.Query("ticket"))
	case "dingtalk", "feishu", "wecom":
		return s.exchangePlatformIdentity(ctx, source, secret, flow.Redirect, c.Query("code"))
	default:
		return enterpriseIdentity{}, errors.New("provider does not use redirect authentication")
	}
}

func (s *Server) validateCASTicket(ctx context.Context, source enterpriseSource, service, ticket string) (enterpriseIdentity, error) {
	if strings.TrimSpace(ticket) == "" {
		return enterpriseIdentity{}, errors.New("CAS ticket is missing")
	}
	target := strings.TrimRight(source.Config.CASServerURL, "/") + "/serviceValidate?" + url.Values{
		"service": {service}, "ticket": {ticket}, "format": {"JSON"},
	}.Encode()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return enterpriseIdentity{}, fmt.Errorf("CAS server returned HTTP %d", response.StatusCode)
	}
	user := ""
	var parsed struct {
		ServiceResponse struct {
			AuthenticationSuccess struct {
				User string `json:"user"`
			} `json:"authenticationSuccess"`
		} `json:"serviceResponse"`
	}
	if json.Unmarshal(raw, &parsed) == nil {
		user = parsed.ServiceResponse.AuthenticationSuccess.User
	}
	if user == "" {
		matches := regexp.MustCompile(`<cas:user>([^<]+)</cas:user>`).FindSubmatch(raw)
		if len(matches) > 1 {
			user = string(matches[1])
		}
	}
	if user == "" {
		return enterpriseIdentity{}, errors.New("CAS ticket validation failed")
	}
	return enterpriseIdentity{Subject: user, Username: user, DisplayName: user}, nil
}

func (s *Server) testPlatformCredentials(ctx context.Context, source enterpriseSource, secret string) error {
	var target string
	var body []byte
	var method = http.MethodPost
	switch source.Provider {
	case "feishu":
		target = "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal"
		body, _ = json.Marshal(map[string]string{"app_id": source.Config.ClientID, "app_secret": secret})
	case "wecom":
		target = "https://qyapi.weixin.qq.com/cgi-bin/gettoken?" + url.Values{
			"corpid": {source.Config.ClientID}, "corpsecret": {secret}}.Encode()
		method = http.MethodGet
	case "dingtalk":
		target = "https://api.dingtalk.com/v1.0/oauth2/accessToken"
		body, _ = json.Marshal(map[string]string{"appKey": source.Config.ClientID, "appSecret": secret})
	default:
		return errors.New("unsupported platform provider")
	}
	request, _ := http.NewRequestWithContext(ctx, method, target, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("platform returned HTTP %d: %s", response.StatusCode, truncateRouteReply(strings.TrimSpace(string(raw))))
	}
	var result map[string]any
	if json.Unmarshal(raw, &result) != nil {
		return errors.New("platform returned an invalid credential response")
	}
	for _, key := range []string{"code", "errcode"} {
		if value, ok := result[key].(float64); ok && value != 0 {
			return fmt.Errorf("platform credential check failed with code %d", int(value))
		}
	}
	return nil
}

func (s *Server) exchangePlatformIdentity(ctx context.Context, source enterpriseSource, secret, redirect, code string) (enterpriseIdentity, error) {
	_ = redirect
	if strings.TrimSpace(code) == "" {
		return enterpriseIdentity{}, errors.New("authorization code is missing")
	}
	switch source.Provider {
	case "feishu":
		return s.exchangeFeishuIdentity(ctx, source, secret, code)
	case "dingtalk":
		return s.exchangeDingTalkIdentity(ctx, source, secret, code)
	case "wecom":
		return s.exchangeWeComIdentity(ctx, source, secret, code)
	default:
		return enterpriseIdentity{}, errors.New("unsupported platform provider")
	}
}

func (s *Server) exchangeFeishuIdentity(ctx context.Context, source enterpriseSource, secret, code string) (enterpriseIdentity, error) {
	appToken, err := postJSONToken(ctx, "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal",
		map[string]any{"app_id": source.Config.ClientID, "app_secret": secret}, "")
	if err != nil {
		return enterpriseIdentity{}, err
	}
	appAccess, _ := appToken["app_access_token"].(string)
	if appAccess == "" {
		return enterpriseIdentity{}, errors.New("Feishu app token missing")
	}
	userToken, err := postJSONToken(ctx, "https://open.feishu.cn/open-apis/authen/v1/oidc/access_token",
		map[string]any{"grant_type": "authorization_code", "code": code}, appAccess)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	data, _ := userToken["data"].(map[string]any)
	access, _ := data["access_token"].(string)
	if access == "" {
		return enterpriseIdentity{}, errors.New("Feishu user token missing")
	}
	info, err := getJSON(ctx, "https://open.feishu.cn/open-apis/authen/v1/user_info", access)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	profile, _ := info["data"].(map[string]any)
	subject := firstNonEmptyString(profile["union_id"], profile["open_id"], profile["user_id"])
	return enterpriseIdentity{Subject: subject, Username: firstNonEmptyString(profile["user_id"], profile["name"], subject),
		DisplayName: firstNonEmptyString(profile["name"], subject)}, nil
}

func (s *Server) exchangeDingTalkIdentity(ctx context.Context, source enterpriseSource, secret, code string) (enterpriseIdentity, error) {
	token, err := postJSONToken(ctx, "https://api.dingtalk.com/v1.0/oauth2/userAccessToken",
		map[string]any{"clientId": source.Config.ClientID, "clientSecret": secret, "code": code, "grantType": "authorization_code"}, "")
	if err != nil {
		return enterpriseIdentity{}, err
	}
	access, _ := token["accessToken"].(string)
	if access == "" {
		return enterpriseIdentity{}, errors.New("DingTalk user token missing")
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.dingtalk.com/v1.0/contact/users/me", nil)
	request.Header.Set("x-acs-dingtalk-access-token", access)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return enterpriseIdentity{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return enterpriseIdentity{}, fmt.Errorf("DingTalk user API returned HTTP %d", response.StatusCode)
	}
	var profile map[string]any
	_ = json.Unmarshal(raw, &profile)
	subject := firstNonEmptyString(profile["unionId"], profile["openId"])
	return enterpriseIdentity{Subject: subject, Username: firstNonEmptyString(profile["nick"], profile["name"], subject),
		DisplayName: firstNonEmptyString(profile["nick"], profile["name"], subject)}, nil
}

func (s *Server) exchangeWeComIdentity(ctx context.Context, source enterpriseSource, secret, code string) (enterpriseIdentity, error) {
	tokenURL := "https://qyapi.weixin.qq.com/cgi-bin/gettoken?" + url.Values{
		"corpid": {source.Config.ClientID}, "corpsecret": {secret}}.Encode()
	token, err := getJSONURL(ctx, tokenURL, "")
	if err != nil {
		return enterpriseIdentity{}, err
	}
	access, _ := token["access_token"].(string)
	if access == "" {
		return enterpriseIdentity{}, errors.New("WeCom access token missing")
	}
	userURL := "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo?" + url.Values{
		"access_token": {access}, "code": {code}}.Encode()
	info, err := getJSONURL(ctx, userURL, "")
	if err != nil {
		return enterpriseIdentity{}, err
	}
	subject := firstNonEmptyString(info["userid"], info["user_ticket"])
	display := subject
	if subject != "" {
		profileURL := "https://qyapi.weixin.qq.com/cgi-bin/user/get?" + url.Values{
			"access_token": {access}, "userid": {subject}}.Encode()
		if profile, profileErr := getJSONURL(ctx, profileURL, ""); profileErr == nil {
			display = firstNonEmptyString(profile["name"], profile["alias"], subject)
		}
	}
	return enterpriseIdentity{Subject: subject, Username: firstNonEmptyString(info["userid"], subject), DisplayName: display}, nil
}

func postJSONToken(ctx context.Context, target string, payload map[string]any, bearer string) (map[string]any, error) {
	body, _ := json.Marshal(payload)
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("platform returned HTTP %d: %s", response.StatusCode, truncateRouteReply(string(raw)))
	}
	result := map[string]any{}
	if json.Unmarshal(raw, &result) != nil {
		return nil, errors.New("platform returned invalid JSON")
	}
	for _, key := range []string{"code", "errcode"} {
		if value, ok := result[key].(float64); ok && value != 0 {
			return nil, fmt.Errorf("platform returned error code %d", int(value))
		}
	}
	return result, nil
}

func getJSON(ctx context.Context, target, bearer string) (map[string]any, error) {
	return getJSONURL(ctx, target, bearer)
}

func getJSONURL(ctx context.Context, target, bearer string) (map[string]any, error) {
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("platform returned HTTP %d", response.StatusCode)
	}
	result := map[string]any{}
	if json.Unmarshal(raw, &result) != nil {
		return nil, errors.New("platform returned invalid JSON")
	}
	for _, key := range []string{"code", "errcode"} {
		if value, ok := result[key].(float64); ok && value != 0 {
			return nil, fmt.Errorf("platform returned error code %d", int(value))
		}
	}
	return result, nil
}

var _ = sql.ErrNoRows
