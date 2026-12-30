package httpserver

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/openapidoc"
)

func openAPIDocument() []byte {
	return openapidoc.Document
}

func (s *Server) handleAdmin(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/admin/openapi.yaml":
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Disposition", `attachment; filename="openapi.yaml"`)
		c.Data(http.StatusOK, "application/yaml; charset=utf-8", openAPIDocument())
		return true
	case "/api/v1/admin/gateway-settings":
		s.handleGatewaySettings(c)
		return true
	case "/api/v1/admin/call-log-settings":
		s.handleCallLogSettings(c)
		return true
	case "/api/v1/admin/system/branding":
		s.handleAdminBranding(c)
		return true
	case "/api/v1/admin/session/settings":
		s.handleSimpleSettings(c, "identity.session_settings")
		return true
	case "/api/v1/admin/mfa/settings":
		s.handleSimpleSettings(c, "identity.mfa_settings")
		return true
	case "/api/v1/admin/task-settings":
		s.handleSimpleSettings(c, "system.task_settings")
		return true
	case "/api/v1/admin/smart-routing/policy":
		s.handleSimpleSettings(c, "smart_routing.policy")
		return true
	case "/api/v1/admin/smart-routing/decision-service":
		s.handleSimpleSettings(c, "smart_routing.decision_service")
		return true
	case "/api/v1/admin/content-compliance/settings":
		s.handleSimpleSettings(c, "content_compliance.settings")
		return true
	case "/api/v1/admin/content-compliance/model-moderation":
		s.handleSimpleSettings(c, "content_compliance.model_moderation")
		return true
	case "/api/v1/admin/content-masking/settings":
		s.handleSimpleSettings(c, "content_masking.settings")
		return true
	case "/api/v1/admin/body-audit-settings":
		s.handleBodyAuditSettings(c)
		return true
	case "/api/v1/admin/vector-service":
		s.handleSimpleSettings(c, "vector_service.settings")
		return true
	case "/api/v1/admin/enterprise-auth":
		s.handleEnterpriseAuth(c)
		return true
	}
	if strings.Contains(route, "/model-playground/") {
		s.gateway.ServePlayground(c, identity.User.ID, 0)
		return true
	}
	if s.handleUserAdmin(c, identity) ||
		s.handleUserGroupAdmin(c, identity) ||
		s.handleUpstreamAdmin(c, identity) ||
		s.handleModelGroupAdmin(c, identity) ||
		s.handleTokenPlanAdmin(c, identity) ||
		s.handleAccessTokenAdmin(c, identity) ||
		s.handleLogsAndOverviewAdmin(c, identity) ||
		s.handleContentAdmin(c, identity) ||
		s.handleRoutingAdmin(c, identity) ||
		s.handleTaskAdmin(c, identity) ||
		s.handleMiscAdmin(c, identity) {
		return true
	}
	return false
}
