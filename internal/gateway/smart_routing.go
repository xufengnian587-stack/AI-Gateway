package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type smartRouteDecision struct {
	Model              string             `json:"selectedModel"`
	SelectedGroupID    int64              `json:"selectedGroupID"`
	Label              string             `json:"routeLabel"`
	Confidence         float64            `json:"confidence"`
	Score              float64            `json:"routeScore"`
	Highest            float64            `json:"highestLabelScore"`
	Second             float64            `json:"secondLabelScore"`
	Margin             float64            `json:"confidenceMargin"`
	Source             string             `json:"decisionSource"`
	FallbackReason     string             `json:"fallbackReason"`
	NormalizedText     string             `json:"normalizedText"`
	LatencyMS          int64              `json:"latencyMS"`
	MatchedFactors     []smartRouteFactor `json:"matchedFactors"`
	ModelCandidates    []string           `json:"modelCandidates"`
	PreviousRouteLabel string             `json:"previousRouteLabel,omitempty"`
}

type smartRouteFactor struct {
	Rank               int     `json:"rank"`
	SampleID           int64   `json:"sampleID"`
	Label              string  `json:"label"`
	Text               string  `json:"text"`
	Similarity         float64 `json:"similarity"`
	EffectiveThreshold float64 `json:"effectiveThreshold"`
	Contribution       string  `json:"contribution"`
}

type SmartRouteFactor = smartRouteFactor

type smartRoutingPolicy struct {
	Enabled                 bool    `json:"enabled"`
	RoutingMode             string  `json:"routingMode"`
	AutoModelName           string  `json:"autoModelName"`
	SimpleModelGroupID      int64   `json:"simpleModelGroupID"`
	ComplexModelGroupID     int64   `json:"complexModelGroupID"`
	RouteThreshold          float64 `json:"routeThreshold"`
	MinimumConfidenceMargin float64 `json:"minimumConfidenceMargin"`
	TopK                    int     `json:"topK"`
}

func (s *Service) applySmartRouting(requestID, model string, payload map[string]any) smartRouteDecision {
	decision := smartRouteDecision{Model: model}
	policy, ok := s.loadSmartRoutingPolicy()
	if !ok || !policy.Enabled || policy.AutoModelName == "" || model != policy.AutoModelName {
		return decision
	}
	text := requestText(payload)
	decision, ok = s.evaluateSmartRoute(policy, text, "")
	if !ok {
		return decision
	}
	if decision.Model == "" {
		decision.Model = model
	}
	s.recordSmartDecision(requestID, text, decision)
	return decision
}

func (s *Service) PreviewSmartRoute(text, previousRouteLabel string) (smartRouteDecision, string) {
	policy, ok := s.loadSmartRoutingPolicy()
	if !ok || !policy.Enabled {
		return smartRouteDecision{}, "smart_routing_disabled"
	}
	decision, ok := s.evaluateSmartRoute(policy, text, previousRouteLabel)
	if !ok {
		return smartRouteDecision{}, "smart_routing_invalid_policy"
	}
	return decision, ""
}

func (s *Service) loadSmartRoutingPolicy() (smartRoutingPolicy, bool) {
	if override, ok := s.settingsOverride["smart"].(map[string]any); ok {
		raw, _ := json.Marshal(override)
		var policy smartRoutingPolicy
		if json.Unmarshal(raw, &policy) == nil {
			if policy.TopK <= 0 || policy.TopK > 20 {
				policy.TopK = 5
			}
			return policy, true
		}
	}
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'smart_routing.policy'").Scan(&raw) != nil {
		return smartRoutingPolicy{}, false
	}
	policy := smartRoutingPolicy{TopK: 5}
	if json.Unmarshal([]byte(raw), &policy) != nil {
		return smartRoutingPolicy{}, false
	}
	if policy.TopK <= 0 {
		policy.TopK = 5
	}
	if policy.TopK > 20 {
		policy.TopK = 20
	}
	return policy, true
}

func (s *Service) evaluateSmartRoute(policy smartRoutingPolicy, text, previousLabel string) (smartRouteDecision, bool) {
	started := time.Now()
	normalized := strings.ToLower(strings.TrimSpace(text))
	var queryVector []float64
	if s.VectorServiceConfigured() {
		ctx, cancel := context.WithTimeout(context.Background(), s.EmbeddingTimeout())
		if vectors, err := s.Embed(ctx, []string{text}); err == nil && len(vectors) == 1 {
			queryVector = vectors[0]
		}
		cancel()
	}
	usedEmbedding := false
	best := map[string]float64{"simple": 0, "complex": 0}
	factors := make([]smartRouteFactor, 0)
	rows, queryErr := s.store.Query(`SELECT id, label, text_ciphertext, COALESCE(vector_ciphertext, ''), COALESCE(threshold, -1)
		FROM smart_route_samples WHERE deleted_at IS NULL`)
	if queryErr == nil && rows != nil {
		defer rows.Close()
		for rows.Next() {
			var label, sample, sampleVectorRaw string
			var id int64
			var threshold float64
			if rows.Scan(&id, &label, &sample, &sampleVectorRaw, &threshold) != nil {
				continue
			}
			if label != "simple" && label != "complex" {
				label = "simple"
			}
			sampleText := strings.TrimPrefix(sample, "plain:")
			similarity := textSimilarity(text, sampleText)
			if len(queryVector) > 0 && sampleVectorRaw != "" {
				if sampleVector := ParseVector(sampleVectorRaw); len(sampleVector) == len(queryVector) {
					similarity = maxFloat(CosineSimilarity(queryVector, sampleVector), 0)
					usedEmbedding = true
				}
			}
			effectiveThreshold := policy.RouteThreshold
			if threshold >= 0 && threshold <= 1 {
				effectiveThreshold = threshold
			}
			factors = append(factors, smartRouteFactor{
				Label: label, SampleID: id, Text: sampleText, Similarity: similarity,
				EffectiveThreshold: effectiveThreshold, Contribution: formatScore(similarity),
			})
			if similarity > best[label] {
				best[label] = similarity
			}
		}
	}
	sortSmartFactors(factors)
	if len(factors) > policy.TopK {
		factors = factors[:policy.TopK]
	}
	for index := range factors {
		factors[index].Rank = index + 1
		factors[index].Contribution = formatScore(maxFloat(factors[index].Similarity-factors[index].EffectiveThreshold, 0))
	}
	highestLabel, secondLabel := "simple", "complex"
	if best["complex"] > best["simple"] {
		highestLabel, secondLabel = "complex", "simple"
	}
	highest, second := best[highestLabel], best[secondLabel]
	margin := highest - second
	label := highestLabel
	fallback := ""
	if highest < policy.RouteThreshold {
		label = "simple"
		fallback = "below_threshold"
	} else if margin < policy.MinimumConfidenceMargin {
		label = "simple"
		fallback = "low_confidence_margin"
	}
	groupID := policy.SimpleModelGroupID
	if label == "complex" {
		groupID = policy.ComplexModelGroupID
	}
	selectedModel := ""
	if groupID > 0 {
		_ = s.store.QueryRow(`SELECT m.request_model_name FROM model_group_members m
			WHERE m.model_group_id = ? ORDER BY m.sort, m.id LIMIT 1`, groupID).Scan(&selectedModel)
	}
	if selectedModel == "" {
		fallback = "model_group_unavailable"
	}
	candidates := make([]string, 0)
	if groupID > 0 {
		candidateRows, _ := s.store.Query(`SELECT request_model_name FROM model_group_members WHERE model_group_id = ? ORDER BY sort, id`, groupID)
		if candidateRows != nil {
			for candidateRows.Next() {
				var candidate string
				if candidateRows.Scan(&candidate) == nil && candidate != "" {
					candidates = append(candidates, candidate)
				}
			}
			_ = candidateRows.Close()
		}
	}
	source := "local"
	if usedEmbedding {
		source = "embedding"
	}
	decision := smartRouteDecision{
		Model: selectedModel, SelectedGroupID: groupID, Label: label, Confidence: highest,
		Score: highest, Highest: highest, Second: second, Margin: margin,
		Source: source, FallbackReason: fallback, NormalizedText: normalized,
		LatencyMS: time.Since(started).Milliseconds(), MatchedFactors: factors,
		ModelCandidates: candidates, PreviousRouteLabel: previousLabel,
	}
	return decision, true
}

func (s *Service) recordSmartDecision(requestID, requestBody string, decision smartRouteDecision) {
	hash := sha256.Sum256([]byte(requestBody))
	textHash := append([]byte(nil), hash[:16]...)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	factors, _ := json.Marshal(decision.MatchedFactors)
	_, _ = s.store.Exec(`INSERT INTO smart_route_decision_logs
		(request_id, text_hash, normalized_text_ciphertext, route_label, confidence, selected_group_id,
		 selected_model, decision_source, route_score, highest_label_score, second_label_score,
		 confidence_margin, fallback_reason, matched_factors_ciphertext, latency_ms, error_message, real_request, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 1, ?)`,
		requestID, textHash, "plain:"+requestBody, decision.Label, decision.Confidence, decision.SelectedGroupID,
		decision.Model, decision.Source, decision.Score, decision.Highest, decision.Second,
		decision.Margin, decision.FallbackReason, string(factors), decision.LatencyMS, now)
}

func sortSmartFactors(factors []smartRouteFactor) {
	for left := 0; left < len(factors); left++ {
		for right := left + 1; right < len(factors); right++ {
			if factors[right].Similarity > factors[left].Similarity {
				factors[left], factors[right] = factors[right], factors[left]
			}
		}
	}
}

func maxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}

func formatScore(value float64) string {
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(value, 'f', 4, 64), "0"), ".")
}

func requestText(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	if messages, ok := payload["messages"].([]any); ok {
		parts := make([]string, 0, len(messages))
		for _, value := range messages {
			if message, ok := value.(map[string]any); ok {
				parts = append(parts, contentText(message["content"]))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	}
	for _, key := range []string{"input", "prompt", "text", "state"} {
		if value, ok := payload[key]; ok {
			raw, _ := json.Marshal(value)
			return string(raw)
		}
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func textSimilarity(left, right string) float64 {
	a, b := textFeatures(left), textFeatures(right)
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	intersection := 0
	for feature := range a {
		if b[feature] {
			intersection++
		}
	}
	union := len(a) + len(b) - intersection
	if union == 0 {
		return 0
	}
	return float64(intersection) / float64(union)
}

func textFeatures(value string) map[string]bool {
	value = strings.ToLower(strings.TrimSpace(value))
	runes := []rune(value)
	features := map[string]bool{}
	for index := 1; index < len(runes); index++ {
		if unicode.IsLetter(runes[index-1]) && unicode.IsLetter(runes[index]) {
			features[string(runes[index-1:index+1])] = true
		}
		if index > 1 && unicode.IsLetter(runes[index-2]) && unicode.IsLetter(runes[index-1]) && unicode.IsLetter(runes[index]) {
			features[string(runes[index-2:index+1])] = true
		}
	}
	for _, word := range strings.Fields(value) {
		word = strings.Trim(word, ".,!?;:\"'()[]{}")
		if len(word) >= 2 {
			features["w:"+word] = true
		}
	}
	return features
}
