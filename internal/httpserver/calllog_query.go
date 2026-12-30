package httpserver

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) callLogListFilter(c *gin.Context, userID int64) (where string, args []any, order string, ok bool) {
	conditions := []string{"1=1"}
	if userID > 0 {
		conditions = append(conditions, "user_id = ?")
		args = append(args, userID)
	}
	if value := strings.TrimSpace(c.Query("userId")); value != "" && userID == 0 {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_user_id", "userId must be an integer")
			return "", nil, "", false
		}
		conditions = append(conditions, "user_id = ?")
		args = append(args, id)
	}
	for _, pair := range []struct{ query, column string }{
		{"apiKeyId", "api_key_id"}, {"userGroupId", "user_group_id"}, {"modelGroupId", "model_group_id"},
		{"upstreamAccountId", "upstream_account_id"}, {"requestModel", "request_model"},
		{"provider", "provider"}, {"accountType", "account_type"}, {"errorCode", "error_code"},
	} {
		if value := strings.TrimSpace(c.Query(pair.query)); value != "" {
			conditions = append(conditions, pair.column+" = ?")
			args = append(args, value)
		}
	}
	if from := strings.TrimSpace(c.Query("from")); from != "" {
		parsed, err := time.Parse(time.RFC3339, from)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_from", "from must be an RFC3339 timestamp")
			return "", nil, "", false
		}
		conditions = append(conditions, "started_at_ms >= ?")
		args = append(args, parsed.UnixMilli())
	}
	if to := strings.TrimSpace(c.Query("to")); to != "" {
		parsed, err := time.Parse(time.RFC3339, to)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_to", "to must be an RFC3339 timestamp")
			return "", nil, "", false
		}
		conditions = append(conditions, "started_at_ms <= ?")
		args = append(args, parsed.UnixMilli())
	}
	if value := strings.TrimSpace(c.Query("responseStatus")); value != "" {
		status, err := strconv.Atoi(value)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_response_status", "responseStatus must be an integer")
			return "", nil, "", false
		}
		conditions = append(conditions, "response_status = ?")
		args = append(args, status)
	}
	if value := strings.TrimSpace(c.Query("responseStatusAbove")); value != "" {
		status, _ := strconv.Atoi(value)
		conditions = append(conditions, "response_status > ?")
		args = append(args, status)
	}
	if value := strings.TrimSpace(c.Query("stream")); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_stream", "stream must be true or false")
			return "", nil, "", false
		}
		conditions = append(conditions, "stream = ?")
		args = append(args, boolInt(parsed))
	}
	if value := strings.TrimSpace(c.Query("resultKind")); value != "" {
		if value == "success" {
			conditions = append(conditions, "result_kind = 0")
		} else {
			conditions = append(conditions, "result_kind <> 0")
		}
	}
	if value := strings.TrimSpace(c.Query("clientProtocol")); value != "" {
		conditions = append(conditions, "client_protocol = ?")
		args = append(args, callLogProtocolNumber(value))
	}
	if keyword := strings.TrimSpace(c.Query("keyword")); keyword != "" {
		conditions = append(conditions, "(request_model LIKE ? OR source_ip LIKE ? OR provider LIKE ? OR lower(hex(request_id)) LIKE ?)")
		pattern := "%" + keyword + "%"
		args = append(args, pattern, pattern, pattern, pattern)
	}
	orderColumn := "started_at_ms"
	sortColumn := strings.TrimSpace(c.Query("sort"))
	if sortColumn == "" {
		sortColumn = strings.TrimSpace(c.Query("sortBy"))
	}
	if mapped, ok := map[string]string{
		"startedAt": "started_at_ms", "startedAtMs": "started_at_ms", "duration": "duration_ms",
		"durationMs": "duration_ms", "firstByte": "first_byte_ms", "firstByteMs": "first_byte_ms",
		"inputTokens": "input_tokens", "outputTokens": "output_tokens", "totalTokens": "total_tokens",
		"cachedTokens": "cached_tokens", "responseStatus": "response_status",
	}[sortColumn]; ok {
		orderColumn = mapped
	}
	orderDirection := "DESC"
	if strings.EqualFold(c.Query("order"), "asc") {
		orderDirection = "ASC"
	}
	return strings.Join(conditions, " AND "), args, " ORDER BY " + orderColumn + " " + orderDirection + ", id DESC", true
}

func callLogProtocolNumber(value string) int {
	switch strings.ToLower(value) {
	case "openai_responses", "openairesponses", "responses":
		return 2
	case "anthropic_messages", "anthropicmessages", "messages", "anthropic":
		return 3
	case "openai_embeddings", "openaiembeddings", "embeddings":
		return 4
	case "rerank":
		return 5
	default:
		if number, err := strconv.Atoi(value); err == nil {
			return number
		}
		return 1
	}
}

func callLogProtocolName(number int) string {
	switch number {
	case 2:
		return "openaiResponses"
	case 3:
		return "anthropicMessages"
	case 4:
		return "openaiEmbeddings"
	case 5:
		return "rerank"
	default:
		return "openaiChatCompletions"
	}
}
