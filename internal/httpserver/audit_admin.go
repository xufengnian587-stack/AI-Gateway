package httpserver

import (
	"database/sql"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func accessTokenRequestAllowed(c *gin.Context, allowedCIDRs string, expiresAt sql.NullString) bool {
	if expiresAt.Valid && expiresAt.String != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, expiresAt.String); err == nil && !time.Now().UTC().Before(parsed) {
			return false
		}
	}
	if strings.TrimSpace(allowedCIDRs) == "" {
		return true
	}
	address := net.ParseIP(c.ClientIP())
	if address == nil {
		return false
	}
	for _, value := range strings.Split(allowedCIDRs, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if ip := net.ParseIP(value); ip != nil && ip.Equal(address) {
			return true
		}
		if _, network, err := net.ParseCIDR(value); err == nil && network.Contains(address) {
			return true
		}
	}
	return false
}

func (s *Server) recordManagementAudit(c *gin.Context, identity *Identity, started time.Time) {
	status := c.Writer.Status()
	result := "success"
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		result = "forbidden"
	} else if status >= 400 {
		result = "failed"
	}
	route := c.FullPath()
	if route == "" {
		route = c.Request.URL.Path
	}
	resourceType, resourceID := auditResource(route)
	var tokenID any
	if identity.AccessTokenID > 0 {
		tokenID = identity.AccessTokenID
	}
	_, _ = s.store.Exec(`INSERT INTO management_api_audit_logs
		(request_id, actor_kind, actor_user_id, token_id, source_ip, action, method, route_template,
		 resource_type, resource_id, result, duration_ms, occurred_at)
		VALUES (?, 'access_token', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.GetString("request_id"), identity.User.ID, tokenID, c.ClientIP(),
		strings.ToLower(c.Request.Method)+" "+strings.ToLower(route), c.Request.Method, route,
		resourceType, resourceID, result, time.Since(started).Milliseconds(), nowRFC3339())
}

func auditResource(route string) (string, any) {
	trimmed := strings.TrimPrefix(route, "/api/v1/admin/")
	segments := strings.Split(trimmed, "/")
	resourceType := strings.TrimSuffix(segments[0], "s")
	var resourceID any
	for _, segment := range segments[1:] {
		if parsable, err := strconv.ParseInt(segment, 10, 64); err == nil {
			resourceID = parsable
			break
		}
	}
	return resourceType, resourceID
}

func (s *Server) listAccessTokenAuditLogs(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column, operator string }{
		{"tokenId", "token_id", "="},
		{"action", "action", "="},
		{"result", "result", "="},
		{"from", "occurred_at", ">="},
		{"to", "occurred_at", "<="},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" "+item.operator+" ?")
			args = append(args, value)
		}
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM management_api_audit_logs WHERE "+clause, args...).Scan(&total)
	rows, _ := s.store.Query(`SELECT a.id, a.request_id, a.actor_kind, a.actor_user_id, a.token_id,
		COALESCE(t.name, ''), a.source_ip, a.action, a.method, a.route_template, a.resource_type,
		a.resource_id, a.result, a.duration_ms, a.occurred_at
		FROM management_api_audit_logs a LEFT JOIN access_tokens t ON t.id = a.token_id
		WHERE `+clause+` ORDER BY a.id DESC LIMIT ? OFFSET ?`, append(args, pageSize, offset)...)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, duration int64
			var requestID, actorKind, tokenName, sourceIP, action, method, route, resourceType, result, occurred string
			var actorUserID, tokenID, resourceID sql.NullInt64
			if rows.Scan(&id, &requestID, &actorKind, &actorUserID, &tokenID, &tokenName, &sourceIP,
				&action, &method, &route, &resourceType, &resourceID, &result, &duration, &occurred) == nil {
				items = append(items, gin.H{
					"id": id, "requestId": requestID, "actorKind": actorKind, "actorUserId": nullableInt(actorUserID),
					"tokenId": nullableInt(tokenID), "tokenName": tokenName, "sourceIp": sourceIP,
					"action": action, "method": method, "routeTemplate": route, "resourceType": resourceType,
					"resourceId": nullableInt(resourceID), "result": result, "durationMs": duration,
					"occurredAt": occurred,
				})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"items": items, "page": page, "pageSize": pageSize, "total": total,
		"gap": gin.H{"dropped": 0, "writeFailures": 0},
	})
}
