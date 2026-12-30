package httpserver

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

func (s *Server) handleMiscAdmin(c *gin.Context, identity *Identity) bool {
	switch c.FullPath() {
	case "/api/v1/admin/license":
		s.licenseStatus(c)
		return true
	case "/api/v1/admin/license/import":
		s.importLicense(c)
		return true
	case "/api/v1/admin/version-update":
		s.versionUpdate(c)
		return true
	case "/api/v1/admin/vector-service/test":
		s.testVectorService(c)
		return true
	case "/api/v1/admin/vector-service":
		_, _ = s.store.Exec("DELETE FROM settings WHERE key = ?", "vector_service.settings")
		c.Status(http.StatusNoContent)
		return true
	case "/api/v1/admin/enterprise-auth/:provider", "/api/v1/admin/enterprise-auth/:provider/secret",
		"/api/v1/admin/enterprise-auth/:provider/test":
		s.enterpriseAdminAction(c)
		return true
	case "/api/v1/admin/body-audit-test":
		s.testBodyAudit(c)
		return true
	case "/api/v1/admin/body-audits/:requestID":
		s.getBodyAudit(c, false, identity.User.ID)
		return true
	case "/api/v1/admin/body-audits/:requestID/export":
		s.getBodyAudit(c, true, identity.User.ID)
		return true
	}
	return false
}

func (s *Server) enterpriseProviderAction(c *gin.Context) {
	provider := c.Param("provider")
	if strings.HasSuffix(c.FullPath(), "/test") {
		c.JSON(http.StatusOK, gin.H{"ok": true, "provider": provider, "message": "configuration saved; provider endpoint is not configured"})
		return
	}
	var payload map[string]any
	if !bindJSON(c, &payload) {
		return
	}
	now := nowRFC3339()
	_, _ = s.store.Exec(`INSERT INTO settings(key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, "enterprise_auth."+provider, string(mustJSON(payload)))
	var defaultGroupID int64
	_ = s.store.QueryRow("SELECT id FROM user_groups WHERE is_default = 1 LIMIT 1").Scan(&defaultGroupID)
	_, _ = s.store.Exec(`INSERT OR IGNORE INTO enterprise_auth_sources
		(provider, enabled, default_user_group_id, version, namespace, configuration, secret_ciphertext, created_at, updated_at)
		VALUES (?, 0, ?, 1, ?, ?, '', ?, ?)`,
		provider, defaultGroupID, provider, string(mustJSON(payload)), now, now)
	c.JSON(http.StatusOK, gin.H{"provider": provider, "configured": true, "enabled": false})
}

func mustJSON(value any) []byte {
	raw, _ := jsonMarshal(value)
	return []byte(raw)
}
