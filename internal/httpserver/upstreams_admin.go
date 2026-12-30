package httpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

type accountModelInput struct {
	ID                int64          `json:"id"`
	ProtocolType      string         `json:"protocolType"`
	Protocols         []string       `json:"protocols"`
	Enabled           *bool          `json:"enabled"`
	Attributes        map[string]any `json:"attributes"`
	UpstreamLimits    map[string]any `json:"upstreamLimits"`
	RequestModelName  string         `json:"requestModelName"`
	UpstreamModelName string         `json:"upstreamModelName"`
}

type upstreamPayload struct {
	Name                 string              `json:"name"`
	Provider             string              `json:"provider"`
	AccountType          string              `json:"accountType"`
	ProtocolType         string              `json:"protocolType"`
	Credential           string              `json:"credential"`
	ServiceBaseURL       string              `json:"serviceBaseURL"`
	UseGatewayProxy      bool                `json:"useGatewayProxy"`
	Protocols            []map[string]any    `json:"protocols"`
	ValidationProtocol   string              `json:"validationProtocol"`
	ValidationModel      string              `json:"validationModel"`
	Models               []accountModelInput `json:"models"`
	Priority             *int                `json:"priority"`
	MaxConcurrency       *int                `json:"maxConcurrency"`
	PerKeyMaxConcurrency *int                `json:"perKeyMaxConcurrency"`
	Enabled              *bool               `json:"enabled"`
	HealthCheck          map[string]any      `json:"healthCheck"`
	Note                 string              `json:"note"`
}

func (s *Server) handleUpstreamAdmin(c *gin.Context, identity *Identity) bool {
	route := c.FullPath()
	switch route {
	case "/api/v1/admin/upstream-accounts":
		if c.Request.Method == http.MethodPost {
			s.createUpstream(c)
		} else {
			s.listUpstreams(c)
		}
		return true
	case "/api/v1/admin/upstream-accounts/import":
		s.importUpstreams(c)
		return true
	case "/api/v1/admin/upstream-accounts/discover-models":
		s.discoverUpstreamModels(c, 0)
		return true
	case "/api/v1/admin/upstream-providers":
		s.upstreamProviders(c)
		return true
	case "/api/v1/admin/upstream-model-options":
		s.upstreamModelOptions(c)
		return true
	case "/api/v1/admin/upstream-accounts/:id":
		id := PathID(c, "id")
		switch c.Request.Method {
		case http.MethodGet:
			view, err := s.upstreamView(id)
			if err != nil {
				fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
				return true
			}
			c.JSON(http.StatusOK, view)
		case http.MethodPut:
			s.updateUpstream(c, id)
		case http.MethodDelete:
			s.deleteUpstream(c, id)
		}
		return true
	case "/api/v1/admin/upstream-accounts/:id/enable", "/api/v1/admin/upstream-accounts/:id/disable":
		id := PathID(c, "id")
		enabled := 1
		if strings.HasSuffix(route, "/disable") {
			enabled = 0
		}
		_, _ = s.store.Exec("UPDATE upstream_accounts SET enabled = ?, updated_at = ? WHERE id = ?", enabled, nowRFC3339(), id)
		view, err := s.upstreamView(id)
		if err != nil {
			fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
			return true
		}
		c.JSON(http.StatusOK, view)
		return true
	case "/api/v1/admin/upstream-accounts/:id/api-keys":
		s.handleUpstreamKeyCollection(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/api-keys/:keyId",
		"/api/v1/admin/upstream-accounts/:id/api-keys/:keyId/enable",
		"/api/v1/admin/upstream-accounts/:id/api-keys/:keyId/disable",
		"/api/v1/admin/upstream-accounts/:id/api-keys/:keyId/recover":
		s.handleUpstreamKeyItem(c, PathID(c, "id"), PathID(c, "keyId"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/models/:modelId":
		s.patchAccountModel(c, PathID(c, "id"), PathID(c, "modelId"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/test-model":
		s.testUpstreamModel(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/test-speech":
		s.testUpstreamSpeech(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/test-transcription":
		s.testUpstreamTranscription(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/upstream-accounts/:id/discover-models":
		s.discoverUpstreamModels(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/health/accounts":
		s.listHealthAccounts(c)
		return true
	case "/api/v1/admin/health/events":
		s.listHealthEvents(c)
		return true
	case "/api/v1/admin/health/accounts/:id/probe":
		s.probeHealthAccount(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/health/accounts/:id/config":
		s.updateHealthConfig(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/models":
		s.listModels(c)
		return true
	case "/api/v1/admin/models/:id":
		s.modelItem(c, PathID(c, "id"))
		return true
	case "/api/v1/admin/models/:id/deployments":
		s.modelDeployments(c, PathID(c, "id"))
		return true
	}
	return false
}

func (s *Server) listUpstreams(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	where := []string{"1=1"}
	args := []any{}
	for _, item := range []struct{ query, column string }{
		{"provider", "provider"}, {"accountType", "account_type"}, {"protocolType", "protocol_type"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" = ?")
			args = append(args, value)
		}
	}
	if status := strings.TrimSpace(c.Query("status")); status == "enabled" {
		where = append(where, "enabled = 1")
	} else if status == "disabled" {
		where = append(where, "enabled = 0")
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		where = append(where, "(name LIKE ? OR provider LIKE ? OR service_base_url LIKE ?)")
		args = append(args, "%"+keyword+"%", "%"+keyword+"%", "%"+keyword+"%")
	}
	clause := strings.Join(where, " AND ")
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM upstream_accounts WHERE "+clause, args...).Scan(&total)
	orderColumn, orderDirection := "priority", "ASC"
	if sortColumn := strings.TrimSpace(c.Query("sort")); sortColumn != "" {
		if mapped, ok := map[string]string{"name": "name", "provider": "provider", "priority": "priority",
			"createdAt": "created_at", "updatedAt": "updated_at", "healthStatus": "health_status"}[sortColumn]; ok {
			orderColumn = mapped
		}
	}
	if strings.EqualFold(c.Query("order"), "desc") {
		orderDirection = "DESC"
	}
	rows, err := s.store.Query("SELECT id FROM upstream_accounts WHERE "+clause+" ORDER BY "+orderColumn+" "+
		orderDirection+", id DESC LIMIT ? OFFSET ?", append(args, pageSize, offset)...)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not list upstream accounts")
		return
	}
	defer rows.Close()
	items := make([]any, 0)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			if view, err := s.upstreamView(id); err == nil {
				items = append(items, view)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) upstreamView(id int64) (gin.H, error) {
	var name, provider, accountType, protocolType, baseURL, credentialMask, validationProtocol, validationModel string
	var priority, maxConcurrency, perKeyConcurrency, enabled, proxy, healthCheckEnabled, healthCheckInterval, healthCheckModel int
	var healthStatus, healthReason, healthDetail, note, created, updated, lastVerified string
	var cooldown sql.NullString
	err := s.store.QueryRow(`SELECT name, provider, account_type, protocol_type, service_base_url, credential_mask,
		validation_protocol, validation_model, priority, max_concurrency, per_key_max_concurrency, use_gateway_proxy,
		enabled, health_status, health_reason, health_detail, cooldown_until, health_check_enabled,
		health_check_interval_minutes, health_check_model_id, last_verified_at, note, created_at, updated_at
		FROM upstream_accounts WHERE id = ?`, id).
		Scan(&name, &provider, &accountType, &protocolType, &baseURL, &credentialMask, &validationProtocol, &validationModel,
			&priority, &maxConcurrency, &perKeyConcurrency, &proxy, &enabled, &healthStatus, &healthReason, &healthDetail,
			&cooldown, &healthCheckEnabled, &healthCheckInterval, &healthCheckModel, &lastVerified, &note, &created, &updated)
	if err != nil {
		return nil, err
	}
	keys := make([]any, 0)
	keyRows, _ := s.store.Query("SELECT id FROM upstream_account_keys WHERE account_id = ? ORDER BY id", id)
	if keyRows != nil {
		defer keyRows.Close()
		for keyRows.Next() {
			var keyID int64
			if keyRows.Scan(&keyID) == nil {
				if view, err := s.upstreamKeyView(id, keyID); err == nil {
					keys = append(keys, view)
				}
			}
		}
	}
	protocols := make([]gin.H, 0)
	protocolRows, _ := s.store.Query("SELECT protocol, route, auth_mode FROM upstream_account_protocols WHERE account_id = ? ORDER BY sort, id", id)
	if protocolRows != nil {
		defer protocolRows.Close()
		for protocolRows.Next() {
			var protocol, route, authMode string
			if protocolRows.Scan(&protocol, &route, &authMode) == nil {
				protocols = append(protocols, gin.H{"protocol": protocol, "route": route, "authMode": authMode})
			}
		}
	}
	models := make([]any, 0)
	protocolTypesMap := map[string]bool{}
	modelRows, _ := s.store.Query(`SELECT uam.id, COALESCE(rm.protocol_type, 'text')
		FROM upstream_account_models uam LEFT JOIN request_model_definitions rm ON rm.id = uam.model_definition_id
		WHERE uam.account_id = ? ORDER BY uam.sort, uam.id`, id)
	if modelRows != nil {
		defer modelRows.Close()
		for modelRows.Next() {
			var modelID int64
			var modelProtocol string
			if modelRows.Scan(&modelID, &modelProtocol) == nil {
				protocolTypesMap[modelProtocol] = true
				if view, err := s.accountModelView(id, modelID); err == nil {
					models = append(models, view)
				}
			}
		}
	}
	protocolTypes := make([]string, 0, len(protocolTypesMap))
	for item := range protocolTypesMap {
		protocolTypes = append(protocolTypes, item)
	}
	sort.Strings(protocolTypes)
	if validationProtocol == "" {
		validationProtocol = defaultModelProtocols(protocolType)[0]
	}
	availableKeys := 0
	for _, raw := range keys {
		if raw.(gin.H)["enabled"].(bool) && raw.(gin.H)["healthStatus"].(string) == "available" {
			availableKeys++
		}
	}
	return gin.H{
		"id": id, "name": name, "provider": provider, "accountType": accountType, "protocolType": protocolType,
		"protocolTypes": protocolTypes, "credentialConfigured": len(keys) > 0 || credentialMask != "", "credentialMask": credentialMask,
		"keyCount": len(keys), "availableKeyCount": availableKeys, "quotaAffectedKeyCount": 0,
		"serviceBaseURL": baseURL, "useGatewayProxy": proxy != 0, "protocols": protocols,
		"validationProtocol": validationProtocol, "validationModel": validationModel, "models": models,
		"priority": priority, "maxConcurrency": maxConcurrency, "perKeyMaxConcurrency": perKeyConcurrency,
		"enabled": enabled != 0, "healthStatus": healthStatus, "healthReason": healthReason, "healthDetail": healthDetail,
		"cooldownUntil": nullableString(cooldown), "lastVerifiedAt": lastVerified,
		"healthCheck": gin.H{"enabled": healthCheckEnabled != 0, "intervalMinutes": healthCheckInterval, "modelId": healthCheckModel},
		"note":        note, "createdAt": created, "updatedAt": updated,
	}, nil
}

func (s *Server) createUpstream(c *gin.Context) {
	var payload upstreamPayload
	if !bindJSON(c, &payload) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.Provider) == "" {
		fail(c, http.StatusBadRequest, "invalid_upstream_account", "name and provider are required")
		return
	}
	if payload.AccountType == "" {
		payload.AccountType = "api_key"
	}
	if payload.ProtocolType == "" && len(payload.Models) > 0 {
		payload.ProtocolType = payload.Models[0].ProtocolType
	}
	if payload.ProtocolType == "" {
		payload.ProtocolType = "text"
	}
	if payload.ServiceBaseURL == "" {
		payload.ServiceBaseURL = defaultProviderBaseURL(payload.Provider)
	}
	if payload.ValidationProtocol == "" {
		payload.ValidationProtocol = defaultModelProtocols(payload.ProtocolType)[0]
	}
	priority := 100
	if payload.Priority != nil {
		priority = *payload.Priority
	}
	maxConcurrency := 0
	if payload.MaxConcurrency != nil {
		maxConcurrency = *payload.MaxConcurrency
	}
	perKeyConcurrency := 0
	if payload.PerKeyMaxConcurrency != nil {
		perKeyConcurrency = *payload.PerKeyMaxConcurrency
	}
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	envelope := ""
	mask := ""
	if payload.Credential != "" {
		envelope, _ = s.vault.EncryptString(payload.Credential)
		mask = maskSecret(payload.Credential)
	}
	healthEnabled, healthInterval, healthModel := parseHealthCheck(payload.HealthCheck)
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO upstream_accounts
		(name, provider, account_type, protocol_type, service_base_url, credential_envelope, credential_mask,
		 validation_protocol, validation_model, priority, max_concurrency, use_gateway_proxy, enabled,
		 health_status, health_reason, health_detail, health_check_enabled, health_check_interval_minutes,
		 health_check_model_id, last_verified_at, note, created_at, updated_at, per_key_max_concurrency)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'available', '', '', ?, ?, ?, ?, ?, ?, ?, ?)`,
		payload.Name, payload.Provider, payload.AccountType, payload.ProtocolType, payload.ServiceBaseURL, envelope, mask,
		payload.ValidationProtocol, payload.ValidationModel, priority, maxConcurrency, boolInt(payload.UseGatewayProxy), boolInt(enabled),
		boolInt(healthEnabled), healthInterval, healthModel, now, payload.Note, now, now, perKeyConcurrency)
	if err != nil {
		fail(c, http.StatusConflict, "upstream_account_name_conflict", "upstream account name already exists")
		return
	}
	id, _ := result.LastInsertId()
	if payload.Credential != "" {
		_, _ = s.store.Exec(`INSERT INTO upstream_account_keys
			(account_id, credential_envelope, credential_mask, note, enabled, health_status, health_reason,
			 health_detail, quota_stage, last_verified_at, created_at, updated_at)
			VALUES (?, ?, ?, '', 1, 'available', '', '', 0, ?, ?, ?)`, id, envelope, mask, now, now, now)
	}
	s.replaceAccountProtocols(id, payload.Protocols)
	for index, model := range payload.Models {
		s.upsertAccountModel(id, payload.ProtocolType, index+1, model)
	}
	view, _ := s.upstreamView(id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) updateUpstream(c *gin.Context, id int64) {
	current, err := s.upstreamView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
		return
	}
	var payload upstreamPayload
	if !bindJSON(c, &payload) {
		return
	}
	name := current["name"].(string)
	if payload.Name != "" {
		name = payload.Name
	}
	provider := current["provider"].(string)
	if payload.Provider != "" {
		provider = payload.Provider
	}
	accountType := current["accountType"].(string)
	if payload.AccountType != "" {
		accountType = payload.AccountType
	}
	protocolType := current["protocolType"].(string)
	if payload.ProtocolType != "" {
		protocolType = payload.ProtocolType
	}
	baseURL := current["serviceBaseURL"].(string)
	if payload.ServiceBaseURL != "" {
		baseURL = payload.ServiceBaseURL
	}
	priority, maxConc, perKey := current["priority"].(int), current["maxConcurrency"].(int), current["perKeyMaxConcurrency"].(int)
	if payload.Priority != nil {
		priority = *payload.Priority
	}
	if payload.MaxConcurrency != nil {
		maxConc = *payload.MaxConcurrency
	}
	if payload.PerKeyMaxConcurrency != nil {
		perKey = *payload.PerKeyMaxConcurrency
	}
	enabled := current["enabled"].(bool)
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	}
	note := current["note"].(string)
	if payload.Note != "" {
		note = payload.Note
	}
	healthEnabled, healthInterval, healthModel := parseHealthCheck(payload.HealthCheck)
	if payload.HealthCheck == nil {
		check := current["healthCheck"].(gin.H)
		healthEnabled = check["enabled"].(bool)
		healthInterval = check["intervalMinutes"].(int)
		healthModel = check["modelId"].(int)
	}
	validationProtocol := current["validationProtocol"].(string)
	if payload.ValidationProtocol != "" {
		validationProtocol = payload.ValidationProtocol
	}
	validationModel := current["validationModel"].(string)
	if payload.ValidationModel != "" {
		validationModel = payload.ValidationModel
	}
	_, err = s.store.Exec(`UPDATE upstream_accounts SET name = ?, provider = ?, account_type = ?, protocol_type = ?,
		service_base_url = ?, priority = ?, max_concurrency = ?, per_key_max_concurrency = ?, use_gateway_proxy = ?,
		enabled = ?, health_check_enabled = ?, health_check_interval_minutes = ?, health_check_model_id = ?,
		validation_protocol = ?, validation_model = ?, note = ?, updated_at = ?
		WHERE id = ?`, name, provider, accountType, protocolType, baseURL, priority, maxConc, perKey, boolInt(payload.UseGatewayProxy),
		boolInt(enabled), boolInt(healthEnabled), healthInterval, healthModel, validationProtocol, validationModel,
		note, nowRFC3339(), id)
	if err != nil {
		fail(c, http.StatusConflict, "upstream_account_update_failed", "could not update upstream account")
		return
	}
	if payload.Protocols != nil {
		s.replaceAccountProtocols(id, payload.Protocols)
	}
	for index, model := range payload.Models {
		s.upsertAccountModel(id, protocolType, index+1, model)
	}
	view, _ := s.upstreamView(id)
	c.JSON(http.StatusOK, view)
}

func (s *Server) deleteUpstream(c *gin.Context, id int64) {
	var name, provider string
	_ = s.store.QueryRow("SELECT name, provider FROM upstream_accounts WHERE id = ?", id).Scan(&name, &provider)
	_, _ = s.store.Exec(`INSERT INTO deleted_resource_labels (resource_type, resource_id, display_name, display_hint, deleted_at)
		VALUES (1, ?, ?, ?, ?)`, id, name, provider, nowRFC3339())
	_, _ = s.store.Exec("DELETE FROM upstream_account_keys WHERE account_id = ?", id)
	_, _ = s.store.Exec("DELETE FROM upstream_account_models WHERE account_id = ?", id)
	_, _ = s.store.Exec("DELETE FROM upstream_account_protocols WHERE account_id = ?", id)
	_, _ = s.store.Exec("DELETE FROM upstream_accounts WHERE id = ?", id)
	if strings.EqualFold(c.Query("deleteRequestModels"), "true") {
		_, _ = s.store.Exec(`DELETE FROM request_model_definitions WHERE id NOT IN
			(SELECT DISTINCT model_definition_id FROM upstream_account_models)`)
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) replaceAccountProtocols(accountID int64, protocols []map[string]any) {
	_, _ = s.store.Exec("DELETE FROM upstream_account_protocols WHERE account_id = ?", accountID)
	now := nowRFC3339()
	for index, item := range protocols {
		protocol := stringValue(item["protocol"])
		route := stringValue(item["route"])
		authMode := stringValue(item["authMode"])
		if protocol == "" {
			continue
		}
		_, _ = s.store.Exec(`INSERT OR IGNORE INTO upstream_account_protocols
			(account_id, protocol, route, auth_mode, sort, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			accountID, protocol, route, authMode, index+1, now, now)
	}
}

func (s *Server) upsertAccountModel(accountID int64, defaultProtocol string, sort int, input accountModelInput) {
	if input.RequestModelName == "" {
		return
	}
	protocol := input.ProtocolType
	if protocol == "" {
		protocol = defaultProtocol
	}
	if protocol == "" {
		protocol = "text"
	}
	upstreamName := input.UpstreamModelName
	if upstreamName == "" {
		upstreamName = input.RequestModelName
	}
	attributes, _ := json.Marshal(input.Attributes)
	if input.Attributes == nil {
		attributes = []byte("{}")
	}
	now := nowRFC3339()
	var definitionID int64
	_ = s.store.QueryRow("SELECT id FROM request_model_definitions WHERE protocol_type = ? AND request_model_name = ?", protocol, input.RequestModelName).Scan(&definitionID)
	if definitionID == 0 {
		result, err := s.store.Exec(`INSERT INTO request_model_definitions
			(protocol_type, request_model_name, attributes, created_at, updated_at, external_enabled, client_protocols)
			VALUES (?, ?, ?, ?, ?, 1, '[]')`, protocol, input.RequestModelName, string(attributes), now, now)
		if err == nil {
			definitionID, _ = result.LastInsertId()
		}
	}
	protocols, _ := json.Marshal(input.Protocols)
	if len(input.Protocols) == 0 {
		protocols, _ = json.Marshal(defaultModelProtocols(protocol))
	} else {
		protocols, _ = json.Marshal(input.Protocols)
	}
	limits, _ := json.Marshal(input.UpstreamLimits)
	if input.UpstreamLimits == nil {
		limits = []byte("{}")
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if input.ID > 0 {
		_, _ = s.store.Exec(`UPDATE upstream_account_models SET model_definition_id = ?, protocols = ?, attribute_overrides = ?,
			upstream_limits = ?, enabled = ?, request_model_name = ?, upstream_model_name = ?, sort = ?, updated_at = ?
			WHERE id = ? AND account_id = ?`, definitionID, string(protocols), string(attributes), string(limits), boolInt(enabled),
			input.RequestModelName, upstreamName, sort, now, input.ID, accountID)
		return
	}
	_, _ = s.store.Exec(`INSERT INTO upstream_account_models
		(model_definition_id, protocols, attribute_overrides, upstream_limits, enabled, health_status, health_reason,
		 health_detail, account_id, request_model_name, upstream_model_name, sort, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'available', '', '', ?, ?, ?, ?, ?, ?)`,
		definitionID, string(protocols), string(attributes), string(limits), boolInt(enabled), accountID,
		input.RequestModelName, upstreamName, sort, now, now)
}

func (s *Server) accountModelView(accountID, modelID int64) (gin.H, error) {
	var definitionID int64
	var requestName, upstreamName string
	var enabled, sort int
	var healthStatus, healthReason, healthDetail, attributes, upstreamLimits, protocols string
	var cooldown, healthChecked sql.NullString
	err := s.store.QueryRow(`SELECT model_definition_id, request_model_name, upstream_model_name, enabled, sort,
		health_status, health_reason, health_detail, cooldown_until, health_checked_at, attribute_overrides, upstream_limits, protocols FROM upstream_account_models
		WHERE id = ? AND account_id = ?`, modelID, accountID).
		Scan(&definitionID, &requestName, &upstreamName, &enabled, &sort, &healthStatus, &healthReason, &healthDetail,
			&cooldown, &healthChecked, &attributes, &upstreamLimits, &protocols)
	if err != nil {
		return nil, err
	}
	var protocol string
	_ = s.store.QueryRow("SELECT protocol_type FROM request_model_definitions WHERE id = ?", definitionID).Scan(&protocol)
	attrs := map[string]any{}
	_ = json.Unmarshal([]byte(attributes), &attrs)
	attrs = normalizedModelAttributes(attrs, protocol)
	protocolList := []string{}
	_ = json.Unmarshal([]byte(protocols), &protocolList)
	if len(protocolList) == 0 {
		protocolList = defaultModelProtocols(protocol)
	}
	limitsMap := map[string]any{}
	_ = json.Unmarshal([]byte(upstreamLimits), &limitsMap)
	return gin.H{
		"id": modelID, "modelDefinitionId": definitionID, "requestModelName": requestName,
		"upstreamModelName": upstreamName, "protocolType": protocol, "protocols": protocolList,
		"enabled": enabled != 0, "healthStatus": healthStatus, "healthReason": healthReason, "healthDetail": healthDetail,
		"cooldownUntil": nullableString(cooldown), "healthCheckedAt": nullableString(healthChecked),
		"sort": sort, "configurationValid": len(protocolList) > 0,
		"probeEligible": protocol == "text",
		"attributes":    attrs, "attributeOverrides": attrs, "upstreamLimits": limitsMap,
		"effectiveAttributes": attrs, "summary": modelAttributeSummary(attrs, protocol),
	}, nil
}

func defaultModelProtocols(protocol string) []string {
	switch protocol {
	case "image":
		return []string{"openaiImages"}
	case "embedding":
		return []string{"openaiEmbeddings"}
	case "rerank":
		return []string{"rerank"}
	case "transcription":
		return []string{"openaiTranscriptions"}
	case "speech":
		return []string{"openaiSpeech"}
	case "decision":
		return []string{"systemOne"}
	default:
		return []string{"openaiChatCompletions"}
	}
}

func normalizedModelAttributes(input map[string]any, protocol string) map[string]any {
	result := map[string]any{}
	for key, value := range input {
		result[key] = value
	}
	if _, ok := result["inputModalities"]; !ok {
		result["inputModalities"] = []any{"text"}
	}
	if _, ok := result["outputModalities"]; !ok {
		output := "text"
		if protocol == "embedding" {
			output = "vector"
		} else if protocol == "rerank" {
			output = "score"
		} else if protocol == "image" {
			output = "image"
		} else if protocol == "speech" {
			output = "audio"
		}
		result["outputModalities"] = []any{output}
	}
	for _, key := range []string{"contextWindow", "maxOutputTokens", "toolCalling", "reasoning", "structuredOutput",
		"imageSizeDescription", "maxImages", "maxInputTokens", "embeddingDimensions", "customDimensions",
		"maxBatchInputs", "maxQueryTokens", "maxDocumentTokens", "maxDocuments"} {
		if _, ok := result[key]; !ok {
			result[key] = nil
		}
	}
	return result
}

func modelAttributeSummary(attrs map[string]any, protocol string) gin.H {
	inputSupported := modalitySet(attrs["inputModalities"], "text")
	outputSupported := modalitySet(attrs["outputModalities"], "text")
	inputModalities := make([]gin.H, 0, 6)
	for _, modality := range []string{"text", "image", "video", "file", "audio", "pdf"} {
		support := "unsupported"
		if inputSupported[modality] {
			support = "supported"
		}
		inputModalities = append(inputModalities, gin.H{"modality": modality, "support": support})
	}
	outputModalities := make([]gin.H, 0, 7)
	for _, modality := range []string{"text", "image", "vector", "score", "audio", "video", "pdf"} {
		support := "unsupported"
		if outputSupported[modality] {
			support = "supported"
		}
		outputModalities = append(outputModalities, gin.H{"modality": modality, "support": support})
	}
	numberSummary := func(key string) gin.H {
		value, ok := attrs[key].(float64)
		if !ok {
			switch typed := attrs[key].(type) {
			case int:
				value, ok = float64(typed), true
			case int64:
				value, ok = float64(typed), true
			case json.Number:
				parsed, err := typed.Float64()
				value, ok = parsed, err == nil
			}
		}
		if !ok || value <= 0 || value != float64(int64(value)) {
			return gin.H{"status": "unknown", "min": nil, "max": nil}
		}
		integer := int64(value)
		return gin.H{"status": "known", "min": integer, "max": integer}
	}
	support := func(key string) string {
		value, ok := attrs[key].(bool)
		if !ok {
			return "unknown"
		}
		if value {
			return "supported"
		}
		return "unsupported"
	}
	imageDescription := gin.H{"status": "unknown", "value": nil}
	if value, ok := attrs["imageSizeDescription"].(string); ok && strings.TrimSpace(value) != "" {
		imageDescription = gin.H{"status": "known", "value": value}
	}
	return gin.H{
		"inputModalities": inputModalities, "outputModalities": outputModalities,
		"contextWindow": numberSummary("contextWindow"), "maxOutputTokens": numberSummary("maxOutputTokens"),
		"maxImages": numberSummary("maxImages"), "maxInputTokens": numberSummary("maxInputTokens"),
		"embeddingDimensions": numberSummary("embeddingDimensions"), "maxBatchInputs": numberSummary("maxBatchInputs"),
		"maxQueryTokens": numberSummary("maxQueryTokens"), "maxDocumentTokens": numberSummary("maxDocumentTokens"),
		"maxDocuments": numberSummary("maxDocuments"), "imageSizeDescription": imageDescription,
		"imageInput":  map[bool]string{true: "supported", false: "unsupported"}[inputSupported["image"]],
		"toolCalling": support("toolCalling"), "reasoning": support("reasoning"), "structuredOutput": support("structuredOutput"),
	}
}

func modalitySet(value any, fallback string) map[string]bool {
	result := map[string]bool{}
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			if text, ok := item.(string); ok {
				result[text] = true
			}
		}
	case []string:
		for _, item := range typed {
			result[item] = true
		}
	}
	if len(result) == 0 {
		result[fallback] = true
	}
	return result
}

func (s *Server) handleUpstreamKeyCollection(c *gin.Context, accountID int64) {
	if c.Request.Method == http.MethodGet {
		rows, _ := s.store.Query("SELECT id FROM upstream_account_keys WHERE account_id = ? ORDER BY id", accountID)
		items := make([]any, 0)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					if view, err := s.upstreamKeyView(accountID, id); err == nil {
						items = append(items, view)
					}
				}
			}
		}
		c.JSON(http.StatusOK, gin.H{"items": items})
		return
	}
	var payload struct {
		Credential string `json:"credential"`
		Note       string `json:"note"`
		Verify     *bool  `json:"verify"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Credential == "" {
		fail(c, http.StatusBadRequest, "credential_required", "credential is required")
		return
	}
	envelope, err := s.vault.EncryptString(payload.Credential)
	if err != nil {
		fail(c, http.StatusInternalServerError, "encryption_failed", "could not encrypt credential")
		return
	}
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO upstream_account_keys
		(account_id, credential_envelope, credential_mask, note, enabled, health_status, health_reason, health_detail,
		 quota_stage, last_verified_at, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 'available', '', '', 0, ?, ?, ?)`,
		accountID, envelope, maskSecret(payload.Credential), payload.Note, now, now, now)
	if err != nil {
		fail(c, http.StatusInternalServerError, "upstream_key_create_failed", "could not create upstream key")
		return
	}
	id, _ := result.LastInsertId()
	if payload.Verify != nil && *payload.Verify {
		var modelID int64
		if s.store.QueryRow(`SELECT id FROM upstream_account_models WHERE account_id = ? AND enabled = 1 ORDER BY sort, id LIMIT 1`, accountID).
			Scan(&modelID) == nil {
			ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
			response, testErr := s.gateway.TestUpstream(ctx, gateway.UpstreamTestRequest{
				AccountID: accountID, ModelID: modelID, KeyID: id, Protocol: "openaiChatCompletions",
				Payload: map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Reply with OK."}}, "max_tokens": 8},
			})
			cancel()
			if testErr != nil {
				status := 0
				if response != nil {
					status = response.StatusCode
				}
				reason := classifyHealthReason(status)
				_, _ = s.store.Exec(`UPDATE upstream_account_keys SET health_status = 'unavailable', health_reason = ?,
					health_detail = ?, cooldown_until = NULL, updated_at = ? WHERE id = ?`,
					reason, truncateHealthDetail(testErr.Error()), nowRFC3339(), id)
				s.recordHealthEvent(accountID, "key", id, maskSecret(payload.Credential), "manual_test",
					"unavailable", reason, status, testErr.Error(), "", nil)
			}
		}
	}
	view, _ := s.upstreamKeyView(accountID, id)
	c.JSON(http.StatusCreated, view)
}

func (s *Server) upstreamKeyView(accountID, keyID int64) (gin.H, error) {
	var note, mask, status, reason, detail string
	var enabled, quotaStage int
	var cooldown, checked, verified sql.NullString
	err := s.store.QueryRow(`SELECT note, credential_mask, enabled, health_status, health_reason, health_detail, quota_stage,
		cooldown_until, health_checked_at, last_verified_at FROM upstream_account_keys WHERE id = ? AND account_id = ?`, keyID, accountID).
		Scan(&note, &mask, &enabled, &status, &reason, &detail, &quotaStage, &cooldown, &checked, &verified)
	if err != nil {
		return nil, err
	}
	return gin.H{"id": keyID, "note": note, "credentialMask": mask, "enabled": enabled != 0, "healthStatus": status,
		"healthReason": reason, "healthDetail": detail, "cooldownUntil": nullableString(cooldown),
		"lastVerifiedAt": nullableString(verified), "healthCheckedAt": nullableString(checked),
		"quotaStage": quotaStage}, nil
}

func (s *Server) handleUpstreamKeyItem(c *gin.Context, accountID, keyID int64) {
	route := c.FullPath()
	switch {
	case c.Request.Method == http.MethodDelete:
		_, _ = s.store.Exec("DELETE FROM upstream_account_keys WHERE id = ? AND account_id = ?", keyID, accountID)
		c.Status(http.StatusNoContent)
		return
	case strings.HasSuffix(route, "/disable"):
		_, _ = s.store.Exec("UPDATE upstream_account_keys SET enabled = 0, updated_at = ? WHERE id = ? AND account_id = ?", nowRFC3339(), keyID, accountID)
	case strings.HasSuffix(route, "/enable"), strings.HasSuffix(route, "/recover"):
		quotaStage := 0
		if strings.HasSuffix(route, "/recover") {
			quotaStage = 0
		}
		_, _ = s.store.Exec("UPDATE upstream_account_keys SET enabled = 1, health_status = 'available', health_reason = '', quota_stage = ?, cooldown_until = NULL, updated_at = ? WHERE id = ? AND account_id = ?",
			quotaStage, nowRFC3339(), keyID, accountID)
	}
	view, err := s.upstreamKeyView(accountID, keyID)
	if err != nil {
		fail(c, http.StatusNotFound, "upstream_key_not_found", "upstream key not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) patchAccountModel(c *gin.Context, accountID, modelID int64) {
	var payload struct {
		Enabled           *bool           `json:"enabled"`
		UpstreamModelName *string         `json:"upstreamModelName"`
		Protocols         *[]string       `json:"protocols"`
		Attributes        *map[string]any `json:"attributes"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.Enabled != nil {
		_, _ = s.store.Exec("UPDATE upstream_account_models SET enabled = ?, updated_at = ? WHERE id = ? AND account_id = ?", boolInt(*payload.Enabled), nowRFC3339(), modelID, accountID)
	}
	if payload.UpstreamModelName != nil {
		_, _ = s.store.Exec("UPDATE upstream_account_models SET upstream_model_name = ?, updated_at = ? WHERE id = ? AND account_id = ?", *payload.UpstreamModelName, nowRFC3339(), modelID, accountID)
	}
	if payload.Protocols != nil {
		raw, _ := json.Marshal(*payload.Protocols)
		_, _ = s.store.Exec("UPDATE upstream_account_models SET protocols = ?, updated_at = ? WHERE id = ? AND account_id = ?", string(raw), nowRFC3339(), modelID, accountID)
	}
	if payload.Attributes != nil {
		raw, _ := json.Marshal(*payload.Attributes)
		_, _ = s.store.Exec("UPDATE upstream_account_models SET attribute_overrides = ?, updated_at = ? WHERE id = ? AND account_id = ?", string(raw), nowRFC3339(), modelID, accountID)
	}
	view, err := s.accountModelView(accountID, modelID)
	if err != nil {
		fail(c, http.StatusNotFound, "upstream_model_not_found", "upstream model not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) upstreamProbe(c *gin.Context, id int64) {
	var enabled int
	if err := s.store.QueryRow("SELECT enabled FROM upstream_accounts WHERE id = ?", id).Scan(&enabled); err != nil {
		fail(c, http.StatusNotFound, "upstream_account_not_found", "upstream account not found")
		return
	}
	_, _ = s.store.Exec("UPDATE upstream_accounts SET health_status = 'available', health_reason = '', health_detail = '', health_checked_at = ?, last_verified_at = ?, updated_at = ? WHERE id = ?", nowRFC3339(), nowRFC3339(), nowRFC3339(), id)
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": "available"})
}

func (s *Server) listModels(c *gin.Context) {
	page, pageSize, offset := pageParams(c)
	var total int64
	_ = s.store.QueryRow("SELECT COUNT(*) FROM request_model_definitions").Scan(&total)
	rows, _ := s.store.Query("SELECT id FROM request_model_definitions ORDER BY id DESC LIMIT ? OFFSET ?", pageSize, offset)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.requestModelView(id); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": page, "pageSize": pageSize, "total": total})
}

func (s *Server) requestModelView(id int64) (gin.H, error) {
	var protocol, name, attributes, protocols string
	var external int64
	err := s.store.QueryRow("SELECT protocol_type, request_model_name, attributes, external_enabled, client_protocols FROM request_model_definitions WHERE id = ?", id).
		Scan(&protocol, &name, &attributes, &external, &protocols)
	if err != nil {
		return nil, err
	}
	var accountCount int64
	_ = s.store.QueryRow("SELECT COUNT(DISTINCT account_id) FROM upstream_account_models WHERE model_definition_id = ? AND enabled = 1", id).Scan(&accountCount)
	attrs := map[string]any{}
	_ = json.Unmarshal([]byte(attributes), &attrs)
	attrs = normalizedModelAttributes(attrs, protocol)
	clientProtocols := []string{}
	_ = json.Unmarshal([]byte(protocols), &clientProtocols)
	available := map[string]bool{}
	rows, _ := s.store.Query("SELECT protocols FROM upstream_account_models WHERE model_definition_id = ? AND enabled = 1", id)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var raw string
			if rows.Scan(&raw) == nil {
				var items []string
				if json.Unmarshal([]byte(raw), &items) == nil {
					for _, item := range items {
						available[item] = true
					}
				}
			}
		}
	}
	availableList := make([]string, 0, len(available))
	for item := range available {
		if clientProtocolAllowed(protocol, item) {
			availableList = append(availableList, item)
		}
	}
	if len(availableList) == 0 {
		for _, item := range defaultModelProtocols(protocol) {
			if clientProtocolAllowed(protocol, item) {
				availableList = append(availableList, item)
			}
		}
	}
	sort.Strings(availableList)
	return gin.H{"id": id, "requestModelName": name, "protocolType": protocol, "accountCount": accountCount,
		"attributes": attrs, "summary": modelAttributeSummary(attrs, protocol), "externalEnabled": external != 0,
		"clientProtocols": clientProtocols, "availableClientProtocols": availableList}, nil
}

func clientProtocolAllowed(protocolType, clientProtocol string) bool {
	allowed := map[string]map[string]bool{
		"text":          {"openaiChatCompletions": true, "openaiResponses": true, "anthropicMessages": true},
		"image":         {"openaiImages": true, "openaiImageEdits": true},
		"embedding":     {"openaiEmbeddings": true},
		"rerank":        {"rerank": true},
		"decision":      {"systemOne": true, "openaiDecisions": true},
		"transcription": {"openaiTranscriptions": true},
		"speech":        {"openaiSpeech": true},
		"realtime":      {"openaiRealtime": true},
	}
	return allowed[protocolType][clientProtocol]
}

func (s *Server) modelItem(c *gin.Context, id int64) {
	if c.Request.Method == http.MethodDelete {
		_, _ = s.store.Exec("DELETE FROM upstream_account_models WHERE model_definition_id = ?", id)
		_, _ = s.store.Exec("DELETE FROM request_model_definitions WHERE id = ?", id)
		c.Status(http.StatusNoContent)
		return
	}
	if c.Request.Method == http.MethodPatch {
		var payload struct {
			Attributes      *map[string]any `json:"attributes"`
			ExternalEnabled *bool           `json:"externalEnabled"`
			ClientProtocols *[]string       `json:"clientProtocols"`
		}
		if !bindJSON(c, &payload) {
			return
		}
		if payload.Attributes != nil {
			raw, _ := json.Marshal(*payload.Attributes)
			_, _ = s.store.Exec("UPDATE request_model_definitions SET attributes = ?, updated_at = ? WHERE id = ?", string(raw), nowRFC3339(), id)
		}
		if payload.ExternalEnabled != nil {
			_, _ = s.store.Exec("UPDATE request_model_definitions SET external_enabled = ?, updated_at = ? WHERE id = ?", boolInt(*payload.ExternalEnabled), nowRFC3339(), id)
		}
		if payload.ClientProtocols != nil {
			raw, _ := json.Marshal(*payload.ClientProtocols)
			_, _ = s.store.Exec("UPDATE request_model_definitions SET client_protocols = ?, updated_at = ? WHERE id = ?", string(raw), nowRFC3339(), id)
		}
	}
	view, err := s.requestModelView(id)
	if err != nil {
		fail(c, http.StatusNotFound, "model_not_found", "model not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) modelDeployments(c *gin.Context, definitionID int64) {
	rows, _ := s.store.Query("SELECT account_id, id FROM upstream_account_models WHERE model_definition_id = ? ORDER BY account_id, id", definitionID)
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var accountID, modelID int64
			if rows.Scan(&accountID, &modelID) == nil {
				if view, err := s.accountModelView(accountID, modelID); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items), "page": 1, "pageSize": 100})
}

func (s *Server) upstreamProviders(c *gin.Context) {
	c.Data(http.StatusOK, "application/json; charset=utf-8", upstreamProvidersJSON)
}

func (s *Server) upstreamModelOptions(c *gin.Context) {
	rows, _ := s.store.Query("SELECT DISTINCT request_model_name, protocol_type FROM upstream_account_models ORDER BY request_model_name")
	items := make([]string, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var name, protocol string
			if rows.Scan(&name, &protocol) == nil {
				items = append(items, name)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "truncated": false})
}

func parseHealthCheck(value map[string]any) (bool, int, int) {
	enabled := false
	interval, modelID := 0, 0
	if value == nil {
		return enabled, interval, modelID
	}
	enabled = boolValue(value["enabled"])
	interval = intValue(value["intervalMinutes"])
	modelID = intValue(value["modelId"])
	return enabled, interval, modelID
}

func defaultProviderBaseURL(provider string) string {
	switch strings.ToLower(provider) {
	case "openai":
		return "https://api.openai.com/v1"
	case "anthropic":
		return "https://api.anthropic.com/v1"
	case "gemini", "google":
		return "https://generativelanguage.googleapis.com/v1beta"
	case "deepseek":
		return "https://api.deepseek.com/v1"
	case "siliconflow":
		return "https://api.siliconflow.cn/v1"
	case "ollama":
		return "http://127.0.0.1:11434/v1"
	default:
		return ""
	}
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

func boolValue(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case json.Number:
		parsed, _ := strconv.ParseBool(string(typed))
		return parsed
	}
	return false
}

func intValue(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case json.Number:
		parsed, _ := strconv.Atoi(string(typed))
		return parsed
	case int:
		return typed
	case int64:
		return int(typed)
	}
	return 0
}
