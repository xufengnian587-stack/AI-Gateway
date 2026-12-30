package gateway

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type maskingFinding struct {
	Type        string `json:"type"`
	RuleID      int64  `json:"ruleID,omitempty"`
	Rule        string `json:"rule,omitempty"`
	MatchType   string `json:"matchType,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Replacement string `json:"replacement,omitempty"`
	Count       int    `json:"count"`
}

type MaskingFinding = maskingFinding

type complianceResult struct {
	Blocked  bool
	Action   string
	Risk     string
	Findings []ginFinding
}

type ginFinding struct {
	Detector      string `json:"detector"`
	PolicyName    string `json:"policyName"`
	Evidence      string `json:"evidence"`
	Action        string `json:"action"`
	Risk          string `json:"risk"`
	PolicyGroupID int64  `json:"policyGroupID"`
	EvidenceID    int64  `json:"evidenceID"`
}

func (s *Service) applyMaskingPayload(payload map[string]any) (int, []maskingFinding, map[string]string) {
	if payload == nil {
		return 0, nil, nil
	}
	rules := s.maskingRules()
	if len(rules) == 0 {
		return 0, nil, nil
	}
	count := 0
	findings := make([]maskingFinding, 0)
	restore := map[string]string{}
	var walk func(any) any
	walk = func(value any) any {
		switch typed := value.(type) {
		case string:
			current := typed
			for _, item := range rules {
				next, occurrences := replaceMaskingWithRestore(current, item.matchType, item.pattern, item.replacement, restore)
				if occurrences > 0 {
					count += occurrences
					current = next
					findings = appendOrIncrementMaskingFinding(findings, maskingFinding{
						Type: item.maskType, RuleID: item.id, Rule: item.name, MatchType: item.matchType,
						Pattern: item.pattern, Replacement: item.replacement, Count: occurrences,
					})
				}
			}
			return current
		case []any:
			for index, item := range typed {
				typed[index] = walk(item)
			}
		case map[string]any:
			for key, item := range typed {
				if key == "model" {
					continue
				}
				typed[key] = walk(item)
			}
		}
		return value
	}
	walk(payload)
	return count, findings, restore
}

type maskingRule struct {
	id                   int64
	name, maskType       string
	matchType            string
	pattern, replacement string
}

var builtinMaskingRules = []struct {
	key, maskType, pattern, replacement string
}{
	{"credential", "credential", `(?i)(?:sk-[a-z0-9_-]{16,}|bearer\s+[a-z0-9._~+/-]{12,}|api[_-]?key\s*[:=]\s*[a-z0-9_-]{8,})`, "[CREDENTIAL]"},
	{"cnResidentID", "cnResidentID", `\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]\b`, "[CN_RESIDENT_ID]"},
	{"bankCard", "bankCard", `\b(?:\d[ -]?){16,19}\b`, "[BANK_CARD]"},
	{"email", "email", `(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`, "[EMAIL]"},
	{"cnMobile", "cnMobile", `(?:\+?86[- ]?)?\b1[3-9]\d{9}\b`, "[CN_MOBILE]"},
	{"ipAddress", "ipAddress", `\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b`, "[IP_ADDRESS]"},
}

func (s *Service) maskingRules() []maskingRule {
	settings := s.maskingSettings()
	if enabled, present := settings["enabled"]; !present || !anyBool(enabled) {
		return nil
	}
	builtins := map[string]bool{"cnMobile": true, "cnResidentID": true, "email": true, "credential": true}
	if configured, ok := settings["builtInTypes"].(map[string]any); ok {
		builtins = map[string]bool{}
		for key, value := range configured {
			builtins[key] = anyBool(value)
		}
	}
	rules := make([]maskingRule, 0)
	for _, item := range builtinMaskingRules {
		if builtins[item.key] {
			rules = append(rules, maskingRule{name: item.key, maskType: item.maskType, matchType: "regex",
				pattern: item.pattern, replacement: item.replacement})
		}
	}
	rows, _ := s.store.Query(`SELECT id, name, match_type, pattern_ciphertext, replacement
		FROM content_masking_custom_rules WHERE enabled = 1 ORDER BY id`)
	if rows != nil {
		for rows.Next() {
			var item maskingRule
			if rows.Scan(&item.id, &item.name, &item.matchType, &item.pattern, &item.replacement) == nil {
				item.pattern = strings.TrimPrefix(item.pattern, "plain:")
				item.maskType = "custom"
				if item.pattern != "" {
					rules = append(rules, item)
				}
			}
		}
		_ = rows.Close()
	}
	return rules
}

func anyBool(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case float64:
		return typed != 0
	case int:
		return typed != 0
	case int64:
		return typed != 0
	}
	return false
}

func appendOrIncrementMaskingFinding(findings []maskingFinding, item maskingFinding) []maskingFinding {
	for index := range findings {
		if findings[index].Type == item.Type && findings[index].RuleID == item.RuleID {
			findings[index].Count += item.Count
			return findings
		}
	}
	return append(findings, item)
}

func replaceMaskingWithRestore(value, matchType, pattern, replacement string, restore map[string]string) (string, int) {
	if strings.EqualFold(matchType, "regex") || strings.EqualFold(matchType, "regexp") {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return value, 0
		}
		matches := compiled.FindAllStringIndex(value, -1)
		if len(matches) == 0 {
			return value, 0
		}
		restored := compiled.ReplaceAllStringFunc(value, func(match string) string {
			restore[replacement] = match
			return replacement
		})
		return restored, len(matches)
	}
	count := strings.Count(value, pattern)
	if count == 0 {
		return value, 0
	}
	restore[replacement] = pattern
	return strings.ReplaceAll(value, pattern, replacement), count
}

func (s *Service) PreviewMasking(text string) (string, int, []maskingFinding) {
	rules := s.maskingRules()
	findings := make([]maskingFinding, 0)
	count := 0
	for _, item := range rules {
		next, occurrences := replaceMaskingWithRestore(text, item.matchType, item.pattern, item.replacement, map[string]string{})
		if occurrences > 0 {
			count += occurrences
			text = next
			findings = appendOrIncrementMaskingFinding(findings, maskingFinding{
				Type: item.maskType, RuleID: item.id, Rule: item.name, MatchType: item.matchType,
				Pattern: item.pattern, Replacement: item.replacement, Count: occurrences,
			})
		}
	}
	return text, count, findings
}

func (s *Service) checkCompliance(text string, output bool) complianceResult {
	result := complianceResult{Findings: []ginFinding{}}
	if strings.TrimSpace(text) == "" {
		return result
	}
	settings := s.complianceSettings()
	if enabled, _ := settings["enabled"].(bool); !enabled {
		return result
	}
	lower := strings.ToLower(text)
	rank := map[string]int{"allow": 0, "audit_only": 1, "drop_history": 2, "block": 3}
	best := 0
	if keywordEnabled, ok := settings["keywordEnabled"].(bool); !ok || keywordEnabled {
		rows, _ := s.store.Query(`SELECT g.id, g.name, w.id, w.word, g.action, g.risk
			FROM content_sensitive_words w JOIN content_policy_groups g ON g.id = w.policy_group_id
			WHERE w.enabled = 1 AND g.enabled = 1 ORDER BY g.id, w.id`)
		if rows != nil {
			for rows.Next() {
				var policyGroupID, evidenceID int64
				var policy, word, action, risk string
				if rows.Scan(&policyGroupID, &policy, &evidenceID, &word, &action, &risk) != nil {
					continue
				}
				if word == "" || !strings.Contains(lower, strings.ToLower(word)) {
					continue
				}
				result.Findings = append(result.Findings, ginFinding{Detector: "keyword", PolicyName: policy, Evidence: word,
					Action: action, Risk: risk, PolicyGroupID: policyGroupID, EvidenceID: evidenceID})
				if rank[action] > best {
					best = rank[action]
					result.Action = action
					result.Risk = risk
				}
			}
			_ = rows.Close()
		}
	}
	semanticEnabled, semanticPresent := settings["semanticEnabled"].(bool)
	threshold, _ := settings["semanticThreshold"].(float64)
	if (!semanticPresent || semanticEnabled) && s.VectorServiceConfigured() && s.vectorSamplesReady() {
		if threshold <= 0 || threshold > 1 {
			threshold = 0.78
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.EmbeddingTimeout())
		vectors, err := s.Embed(ctx, []string{text})
		cancel()
		if err == nil && len(vectors) == 1 {
			rows, _ := s.store.Query(`SELECT s.id, s.policy_group_id, COALESCE(s.vector_ciphertext,''), g.name, g.action, g.risk
				FROM content_semantic_samples s JOIN content_policy_groups g ON g.id = s.policy_group_id
				WHERE s.enabled = 1 AND g.enabled = 1 AND s.vector_dim > 0 AND COALESCE(s.vector_ciphertext,'') <> ''`)
			bestByGroup := map[int64]struct {
				score    float64
				sampleID int64
				sample   string
				policy   string
				action   string
				risk     string
			}{}
			if rows != nil {
				for rows.Next() {
					var sampleID, groupID int64
					var vectorRaw, policy, action, risk string
					if rows.Scan(&sampleID, &groupID, &vectorRaw, &policy, &action, &risk) != nil {
						continue
					}
					score := CosineSimilarity(vectors[0], ParseVector(vectorRaw))
					if current, exists := bestByGroup[groupID]; !exists || score > current.score {
						bestByGroup[groupID] = struct {
							score    float64
							sampleID int64
							sample   string
							policy   string
							action   string
							risk     string
						}{score: score, sampleID: sampleID, policy: policy, action: action, risk: risk}
					}
				}
				_ = rows.Close()
			}
			for groupID, match := range bestByGroup {
				if match.score < threshold {
					continue
				}
				result.Findings = append(result.Findings, ginFinding{Detector: "semantic", PolicyName: match.policy,
					Evidence: formatScore(match.score), Action: match.action, Risk: match.risk,
					PolicyGroupID: groupID, EvidenceID: match.sampleID})
				if rank[match.action] > best {
					best = rank[match.action]
					result.Action, result.Risk = match.action, match.risk
				}
			}
		}
	}
	if moderationEnabled, _ := settings["modelModerationEnabled"].(bool); moderationEnabled {
		if flagged, reason, moderationErr := s.Moderate(context.Background(), text, !output); moderationErr == nil && flagged {
			groupID := int64(0)
			var rawModeration string
			_ = s.store.QueryRow("SELECT value FROM settings WHERE key = 'content_compliance.model_moderation'").Scan(&rawModeration)
			var moderationSettings map[string]any
			_ = json.Unmarshal([]byte(rawModeration), &moderationSettings)
			groupID = int64(intValueDefault(moderationSettings["policyGroupID"], 0))
			action := "block"
			result.Findings = append(result.Findings, ginFinding{Detector: "model_moderation",
				PolicyName: "Model moderation", Evidence: reason, Action: action, Risk: "high",
				PolicyGroupID: groupID, EvidenceID: 0})
			if rank[action] > best {
				best = rank[action]
				result.Action, result.Risk = action, "high"
			}
		}
	}
	if best == 0 {
		result.Action = "allow"
		return result
	}
	result.Blocked = !output && result.Action == "block"
	return result
}

func (s *Service) vectorSamplesReady() bool {
	var count int
	_ = s.store.QueryRow(`SELECT COUNT(*) FROM content_semantic_samples s
		JOIN content_policy_groups g ON g.id = s.policy_group_id
		WHERE s.enabled = 1 AND g.enabled = 1 AND s.vector_dim > 0`).Scan(&count)
	return count > 0
}

func (s *Service) maskingSettings() map[string]any {
	if override, ok := s.settingsOverride["masking"].(map[string]any); ok {
		return override
	}
	settings := map[string]any{}
	var raw string
	_ = s.store.QueryRow("SELECT value FROM settings WHERE key = 'content_masking.settings'").Scan(&raw)
	_ = json.Unmarshal([]byte(raw), &settings)
	return settings
}

func (s *Service) complianceSettings() map[string]any {
	if override, ok := s.settingsOverride["compliance"].(map[string]any); ok {
		return override
	}
	settings := map[string]any{}
	var raw string
	_ = s.store.QueryRow("SELECT value FROM settings WHERE key = 'content_compliance.settings'").Scan(&raw)
	_ = json.Unmarshal([]byte(raw), &settings)
	return settings
}

func (s *Service) recordMaskingEvent(requestID, model, route string, stream bool, count int, findings []maskingFinding, restored int, started time.Time, failure string) {
	if count == 0 && failure == "" {
		return
	}
	raw, _ := json.Marshal(findings)
	status := "masked"
	if failure != "" {
		status = "failed"
	}
	_, _ = s.store.Exec(`INSERT INTO content_masking_events
		(request_id, occurred_at, request_model, client_protocol, stream, status, duration_ms, replacement_count,
		 restored_count, findings_json, failure_code)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		requestID, time.Now().UTC().Format(time.RFC3339Nano), model, clientProtocolName(route), boolInt(stream),
		status, time.Since(started).Milliseconds(), count, restored, string(raw), failure)
}

func (s *Service) recordComplianceAudit(requestID, model, route string, who caller, status int, compliance complianceResult) {
	if len(compliance.Findings) == 0 && compliance.Action == "" {
		return
	}
	action := compliance.Action
	if action == "" {
		action = "allow"
	}
	risk := compliance.Risk
	if risk == "" {
		risk = "low"
	}
	findings, _ := json.Marshal(compliance.Findings)
	policyItems := make([]map[string]any, 0)
	seenPolicies := map[string]bool{}
	for _, finding := range compliance.Findings {
		if seenPolicies[finding.PolicyName] {
			continue
		}
		seenPolicies[finding.PolicyName] = true
		policyItems = append(policyItems, map[string]any{
			"id": finding.PolicyGroupID, "name": finding.PolicyName, "action": finding.Action, "risk": finding.Risk,
		})
	}
	policies, _ := json.Marshal(policyItems)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.store.Exec(`INSERT INTO content_audits
		(occurred_at, request_id, user_id, api_key_id, request_model, client_protocol, findings_json, policies_json,
		 semantic_check_ciphertext, risk, action, status_code, history_drop_count, created_at, guardrail_check_ciphertext)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, 0, ?, '')`,
		now, requestID, who.UserID, who.APIKeyID, model, clientProtocolName(route),
		string(findings), string(policies), risk, action, status, now)
}

func clientProtocolName(route string) string {
	switch route {
	case "/v1/chat/completions":
		return "openaiChatCompletions"
	case "/v1/responses":
		return "openaiResponses"
	case "/v1/messages":
		return "anthropicMessages"
	case "/v1/embeddings":
		return "openaiEmbeddings"
	case "/v1/rerank", "/rerank":
		return "rerank"
	default:
		return "openaiChatCompletions"
	}
}

func payloadText(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func dropOldestMessage(payload map[string]any) bool {
	messages, ok := payload["messages"].([]any)
	if !ok {
		return false
	}
	removeAt := -1
	for index, value := range messages {
		if message, ok := value.(map[string]any); ok {
			role, _ := message["role"].(string)
			if role != "system" && role != "developer" {
				removeAt = index
				break
			}
		}
	}
	if removeAt < 0 || len(messages)-removeAt <= 1 {
		return false
	}
	result := make([]any, 0, len(messages)-1)
	result = append(result, messages[:removeAt]...)
	result = append(result, messages[removeAt+1:]...)
	payload["messages"] = result
	return true
}

func (s *Service) quotaAvailable(who caller) (bool, int64, int64) {
	state := s.quotaStateForUser(who.UserID, who.UserGroupID)
	if !state.HasLimit {
		return true, 0, 0
	}
	return state.Used < state.Limit, state.Used, state.Limit
}

func (s *Service) updateUsageTotals(userID int64, u *usage) {
	if userID <= 0 || u == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.store.Exec(`INSERT INTO user_usage_totals
		(user_id, request_count, unknown_usage_request_count, input_tokens, output_tokens, total_tokens, cached_tokens, updated_at)
		VALUES (?, 1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			request_count = request_count + 1,
			unknown_usage_request_count = unknown_usage_request_count + excluded.unknown_usage_request_count,
			input_tokens = input_tokens + excluded.input_tokens,
			output_tokens = output_tokens + excluded.output_tokens,
			total_tokens = total_tokens + excluded.total_tokens,
			cached_tokens = cached_tokens + excluded.cached_tokens,
			updated_at = excluded.updated_at`,
		userID, boolInt(u.Total == 0), u.Input, u.Output, u.Total, u.Cached, now)
}

func quotaNumbers(used, quota int64) (string, string) {
	return strconv.FormatInt(used, 10), strconv.FormatInt(quota, 10)
}

func requestSourceIP(c interface {
	ClientIP() string
	GetHeader(string) string
}, settings map[string]any) string {
	if header, ok := settings["sourceIpHeader"].(string); ok && strings.TrimSpace(header) != "" {
		if value := strings.TrimSpace(c.GetHeader(header)); value != "" {
			if host, _, err := net.SplitHostPort(value); err == nil {
				return host
			}
			return value
		}
	}
	return c.ClientIP()
}

func sourceAllowed(settings map[string]any, source string) bool {
	raw := settings["allowedCidrs"]
	values := make([]string, 0)
	switch typed := raw.(type) {
	case []any:
		for _, item := range typed {
			if text, ok := item.(string); ok {
				values = append(values, text)
			}
		}
	case []string:
		values = append(values, typed...)
	}
	if len(values) == 0 {
		return true
	}
	address := net.ParseIP(source)
	if address == nil {
		return false
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if net.ParseIP(value) != nil {
			if net.ParseIP(value).Equal(address) {
				return true
			}
			continue
		}
		if _, network, err := net.ParseCIDR(value); err == nil && network.Contains(address) {
			return true
		}
	}
	return false
}
