package httpserver

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
	"github.com/xufengnian587-stack/AI-Gateway/internal/webui"
)

type Server struct {
	cfg       config.Config
	store     *persistence.Store
	vault     *auth.Vault
	engine    *gin.Engine
	gateway   *gateway.Service
	startedAt time.Time
	logger    *slog.Logger
	mu        sync.RWMutex
}

type Identity struct {
	User          *auth.User
	Session       *auth.Session
	Management    bool
	AccessTokenID int64
}

func New(cfg config.Config, store *persistence.Store, vault *auth.Vault, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stdout, nil))
	}
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(gin.Recovery())
	engine.MaxMultipartMemory = 64 << 20
	server := &Server{
		cfg:       cfg,
		store:     store,
		vault:     vault,
		engine:    engine,
		gateway:   gateway.New(cfg, store, vault, logger),
		startedAt: time.Now().UTC(),
		logger:    logger,
	}
	engine.Use(server.middleware())
	for _, route := range Routes() {
		engine.Handle(route.Method, route.Path, server.dispatch)
	}
	engine.NoRoute(server.serveWeb)
	return server
}

func (s *Server) Handler() http.Handler {
	return s.engine
}

func (s *Server) middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetHeader("X-Request-Id")
		if requestID == "" {
			raw := make([]byte, 16)
			_, _ = rand.Read(raw)
			requestID = hex.EncodeToString(raw)
		}
		c.Header("X-Request-Id", requestID)
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Content-Security-Policy", "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self'; frame-src 'none'; worker-src 'self'; manifest-src 'self'")
		c.Set("request_id", requestID)
		c.Next()
	}
}

func (s *Server) dispatch(c *gin.Context) {
	route := c.FullPath()
	if route == "" {
		route = c.Request.URL.Path
	}
	if strings.HasPrefix(route, "/api/v1/admin/") {
		identity, ok := s.requireManagement(c)
		if !ok {
			return
		}
		if !identity.Management && c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			if !s.requireCSRF(c, identity.Session) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": "csrf_invalid", "message": "invalid CSRF token"})
				return
			}
		}
		started := time.Now()
		handled := s.handleAdmin(c, identity)
		if identity.Management {
			s.recordManagementAudit(c, identity, started)
		}
		if handled {
			return
		}
		s.genericFallback(c)
		return
	}
	if strings.HasPrefix(route, "/api/v1/console/") || strings.HasPrefix(route, "/api/v1/auth/") && route != "/api/v1/auth/csrf" && route != "/api/v1/auth/login" && route != "/api/v1/auth/enterprise" && !strings.HasPrefix(route, "/api/v1/auth/enterprise/") && !strings.HasPrefix(route, "/api/v1/auth/mfa/challenge/") {
		identity, ok := s.requireBrowser(c)
		if !ok {
			return
		}
		if err := s.requireCSRF(c, identity.Session); !err && c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead && route != "/api/v1/auth/logout" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": "csrf_invalid", "message": "invalid CSRF token"})
			return
		}
		if s.handleConsole(c, identity) || s.handleAuth(c, identity) {
			return
		}
		s.genericFallback(c)
		return
	}
	if s.handlePublic(c) {
		return
	}
	if s.handleAuth(c, nil) {
		return
	}
	if strings.HasPrefix(route, "/v1/") || route == "/rerank" {
		s.gateway.Handle(c)
		return
	}
	s.genericFallback(c)
}

func (s *Server) handlePublic(c *gin.Context) bool {
	route := c.FullPath()
	if route == "/api/v1/auth/enterprise" {
		s.handleEnterpriseLogin(c)
		return true
	}
	if strings.HasPrefix(route, "/api/v1/auth/enterprise/") {
		s.handleEnterpriseAction(c)
		return true
	}
	switch route {
	case "/health/live":
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
		return true
	case "/health/ready":
		if err := s.store.Ping(); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "error": "database_unavailable"})
		} else {
			c.JSON(http.StatusOK, gin.H{"status": "ready"})
		}
		return true
	case "/api/v1/branding":
		s.handleBranding(c)
		return true
	case "/api/v1/branding/assets/:kind/:digest":
		c.Status(http.StatusNotFound)
		return true
	case "/api/v1/auth/csrf":
		s.handleLoginCSRF(c)
		return true
	case "/api/v1/auth/login":
		s.handleLogin(c)
		return true
	case "/api/v1/auth/mfa/challenge/setup":
		s.handleMFAChallengeSetup(c)
		return true
	case "/api/v1/auth/mfa/challenge/setup/confirm":
		s.handleMFAChallengeSetupConfirm(c)
		return true
	case "/api/v1/auth/mfa/challenge/verify":
		s.handleMFAChallengeVerify(c)
		return true
	}
	return false
}

func (s *Server) requireBrowser(c *gin.Context) (*Identity, bool) {
	token, err := c.Cookie(auth.SessionCookieName)
	if err == nil && token != "" {
		session, findErr := auth.FindSessionWithIdleTimeout(s.store, token, time.Now().UTC(), s.sessionIdleTimeout())
		if findErr == nil {
			user, userErr := auth.FindUserByID(s.store, session.UserID)
			if userErr == nil && !user.Disabled {
				if expired(user.ExpiresAt) {
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": "session_expired", "message": "account has expired"})
					return nil, false
				}
				return &Identity{User: user, Session: session}, true
			}
		}
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": "unauthenticated", "message": "authentication required"})
	return nil, false
}

func (s *Server) sessionIdleTimeout() time.Duration {
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'identity.session_settings'").Scan(&raw) != nil {
		return time.Hour
	}
	var settings struct {
		IdleTimeoutMinutes int `json:"idleTimeoutMinutes"`
	}
	if jsonUnmarshal(raw, &settings) != nil || settings.IdleTimeoutMinutes <= 0 {
		return time.Hour
	}
	return time.Duration(settings.IdleTimeoutMinutes) * time.Minute
}

func (s *Server) requireManagement(c *gin.Context) (*Identity, bool) {
	if token := bearerToken(c.GetHeader("Authorization")); token != "" {
		var id, ownerID int64
		var disabled int
		var allowedCIDRs string
		var expiresAt sql.NullString
		err := s.store.QueryRow(`SELECT id, owner_user_id, disabled, allowed_cidrs, expires_at FROM access_tokens
			WHERE token_hash = ? AND purpose IN ('management_api', 'mcp', 'management-api', 'admin')`,
			persistence.HashToken(token)).Scan(&id, &ownerID, &disabled, &allowedCIDRs, &expiresAt)
		if err == nil && disabled == 0 && accessTokenRequestAllowed(c, allowedCIDRs, expiresAt) {
			user, userErr := auth.FindUserByID(s.store, ownerID)
			if userErr == nil && !user.Disabled && (user.Role == "admin" || user.Role == "readonly_admin") {
				_, _ = s.store.Exec("UPDATE access_tokens SET request_count = request_count + 1, last_used_at = ?, last_used_ip = ? WHERE id = ?",
					time.Now().UTC().Format(time.RFC3339Nano), c.ClientIP(), id)
				return &Identity{User: user, Management: true, AccessTokenID: id}, true
			}
		}
	}
	return s.requireBrowser(c)
}

func (s *Server) requireCSRF(c *gin.Context, session *auth.Session) bool {
	if session == nil {
		return false
	}
	token := c.GetHeader("X-CSRF-Token")
	if token == "" {
		token, _ = c.Cookie(auth.CSRFCookieName)
	}
	return auth.VerifyCSRF(session, token)
}

func (s *Server) handleAuth(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/auth/current":
		s.handleCurrentUser(c, identity)
		return true
	case "/api/v1/auth/logout":
		s.handleLogout(c, identity)
		return true
	case "/api/v1/auth/password":
		s.handleChangePassword(c, identity)
		return true
	case "/api/v1/auth/username":
		s.handleChangeUsername(c, identity)
		return true
	case "/api/v1/auth/mfa/status":
		s.handleMFAStatus(c, identity)
		return true
	case "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/challenge/setup":
		s.handleMFASetup(c, identity)
		return true
	case "/api/v1/auth/mfa/setup/confirm", "/api/v1/auth/mfa/challenge/setup/confirm":
		s.handleMFAConfirm(c, identity)
		return true
	case "/api/v1/auth/mfa", "/api/v1/auth/mfa/challenge/verify":
		s.handleMFADelete(c, identity)
		return true
	case "/api/v1/auth/enterprise":
		s.handleEnterpriseLogin(c)
		return true
	}
	return false
}

func (s *Server) handleBranding(c *gin.Context) {
	branding := map[string]any{
		"displayName":     "",
		"logoUrl":         nil,
		"iconUrl":         nil,
		"illustrationUrl": nil,
	}
	if raw := s.setting("system.branding"); raw != "" {
		var stored map[string]any
		_ = jsonUnmarshal(raw, &stored)
		if value, ok := stored["displayName"].(string); ok {
			branding["displayName"] = value
		}
		for pngKey, urlKey := range map[string]string{"logoPng": "logoUrl", "iconPng": "iconUrl",
			"illustrationPng": "illustrationUrl"} {
			if value, ok := stored[pngKey].(string); ok && value != "" {
				branding[urlKey] = "data:image/png;base64," + value
			}
		}
	}
	c.JSON(http.StatusOK, branding)
}

func (s *Server) handleEnterpriseLogin(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"mfa": "authenticated"})
}

func (s *Server) serveWeb(c *gin.Context) {
	if strings.HasPrefix(c.Request.URL.Path, "/api/") || strings.HasPrefix(c.Request.URL.Path, "/v1/") {
		c.JSON(http.StatusNotFound, gin.H{"code": "not_found", "message": "route not found"})
		return
	}
	web := webui.Files()
	name := strings.TrimPrefix(path.Clean(c.Request.URL.Path), "/")
	if name == "." || name == "" {
		name = "index.html"
	}
	if data, err := fs.ReadFile(web, name); err == nil {
		if name == "index.html" {
			c.Header("Cache-Control", "no-cache")
		} else if strings.HasPrefix(name, "assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType == "" {
			contentType = http.DetectContentType(data)
		}
		c.Data(http.StatusOK, contentType, data)
		return
	}
	if path.Ext(name) != "" {
		c.Status(http.StatusNotFound)
		return
	}
	data, err := fs.ReadFile(web, "index.html")
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Data(http.StatusOK, "text/html; charset=utf-8", data)
}

func (s *Server) genericFallback(c *gin.Context) {
	if c.Request.Method == http.MethodGet {
		c.JSON(http.StatusOK, gin.H{"items": []any{}, "total": 0, "page": 1, "pageSize": 20})
		return
	}
	c.JSON(http.StatusOK, gin.H{})
}

func (s *Server) setting(key string) string {
	var value string
	if err := s.store.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&value); err != nil {
		return ""
	}
	return value
}

func (s *Server) setSetting(key string, value any) error {
	raw, err := jsonMarshal(value)
	if err != nil {
		return err
	}
	return s.setRawSetting(key, raw)
}

func (s *Server) setRawSetting(key, raw string) error {
	_, err := s.store.Exec("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, raw)
	return err
}

func PathID(c *gin.Context, name string) int64 {
	var id int64
	_, _ = fmt.Sscan(c.Param(name), &id)
	return id
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

func expired(value sql.NullString) bool {
	if !value.Valid || value.String == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, value.String)
	return err == nil && time.Now().After(t)
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
