package httpserver

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type usageAggregate struct {
	Requests       int64
	KnownTokenReqs int64
	Input          int64
	Output         int64
	Total          int64
	Cached         int64
}

const usageAggregateSelect = `COUNT(*),
	COALESCE(SUM(CASE WHEN total_tokens > 0 THEN 1 ELSE 0 END),0),
	COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
	COALESCE(SUM(total_tokens),0), COALESCE(SUM(cached_tokens),0)`

func (aggregate *usageAggregate) destinations() []any {
	return []any{&aggregate.Requests, &aggregate.KnownTokenReqs, &aggregate.Input, &aggregate.Output, &aggregate.Total, &aggregate.Cached}
}

func usageAggregateValues(aggregate usageAggregate) gin.H {
	searchUnits := any(nil)
	if aggregate.Requests > 0 {
		searchUnits = "0"
	}
	return gin.H{
		"billableCharacters": nil, "knownBillableCharactersCount": "0",
		"inputAudioTokens": nil, "knownInputAudioTokensCount": "0",
		"outputAudioTokens": nil, "knownOutputAudioTokensCount": "0",
		"inputTextTokens": nil, "knownInputTextTokensCount": "0",
		"outputTextTokens": nil, "knownOutputTextTokensCount": "0",
		"inputAudioDurationBreakdown": []any{}, "outputAudioDurationBreakdown": []any{},
		"inputAudioDurationMs": nil, "knownInputAudioDurationMsCount": "0",
		"outputAudioDurationMs": nil, "knownOutputAudioDurationMsCount": "0",
		"inputCharacters": nil, "knownInputCharactersCount": "0",
		"requestCount": strconv.FormatInt(aggregate.Requests, 10),
		"inputTokens":  strconv.FormatInt(aggregate.Input, 10), "outputTokens": strconv.FormatInt(aggregate.Output, 10),
		"totalTokens": strconv.FormatInt(aggregate.Total, 10), "cachedTokens": strconv.FormatInt(aggregate.Cached, 10),
		"searchUnits": searchUnits, "knownTokenRequestCount": strconv.FormatInt(aggregate.KnownTokenReqs, 10),
		"missingTokenRequestCount": strconv.FormatInt(aggregate.Requests-aggregate.KnownTokenReqs, 10),
	}
}

func (s *Server) usageStatisticsDetailed(c *gin.Context) {
	now := time.Now().UTC()
	from := now.Add(-24 * time.Hour)
	to := now
	if value := c.Query("from"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			from = parsed.UTC()
		}
	}
	if value := c.Query("to"); value != "" {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			to = parsed.UTC()
		}
	}
	where := []string{"started_at_ms >= ?", "started_at_ms <= ?"}
	args := []any{from.UnixMilli(), to.UnixMilli()}
	for _, item := range []struct{ query, column string }{
		{"userGroupId", "user_group_id"}, {"userId", "user_id"}, {"apiKeyId", "api_key_id"},
		{"provider", "provider"}, {"model", "request_model"}, {"modelGroupId", "model_group_id"},
		{"upstreamAccountId", "upstream_account_id"}, {"accountType", "account_type"},
	} {
		if value := strings.TrimSpace(c.Query(item.query)); value != "" {
			where = append(where, item.column+" = ?")
			args = append(args, value)
		}
	}
	if protocol := strings.TrimSpace(c.Query("clientProtocol")); protocol != "" {
		where = append(where, "client_protocol = ?")
		args = append(args, callLogProtocolNumber(protocol))
	}
	clause := strings.Join(where, " AND ")
	var overview usageAggregate
	_ = s.store.QueryRow("SELECT "+usageAggregateSelect+" FROM call_logs WHERE "+clause, args...).Scan(overview.destinations()...)
	retentionDays := 30
	if value := intValue(s.gatewaySettings()["logRetentionDays"]); value > 0 {
		retentionDays = value
	}
	c.JSON(http.StatusOK, gin.H{
		"clients":          s.usageBreakdown("client_protocol", clause, args),
		"range":            gin.H{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339Nano), "retentionDays": retentionDays},
		"summary":          usageAggregateValues(overview),
		"providers":        s.usageBreakdown("provider", clause, args),
		"models":           s.usageBreakdown("request_model", clause, args),
		"modelGroups":      s.usageBreakdown("model_group_id", clause, args),
		"upstreamAccounts": s.usageBreakdown("upstream_account_id", clause, args),
		"userGroups":       s.usageBreakdown("user_group_id", clause, args),
		"users":            s.usageBreakdown("user_id", clause, args),
	})
}

func (s *Server) usageBreakdown(column, where string, args []any) []gin.H {
	rows, _ := s.store.Query("SELECT CAST(COALESCE("+column+",0) AS TEXT), "+usageAggregateSelect+
		" FROM call_logs WHERE "+where+" GROUP BY COALESCE("+column+",0) ORDER BY SUM(total_tokens) DESC, COUNT(*) DESC LIMIT 20", args...)
	items := make([]gin.H, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var rawKey string
			var aggregate usageAggregate
			dest := append([]any{&rawKey}, aggregate.destinations()...)
			if rows.Scan(dest...) != nil {
				continue
			}
			item := usageAggregateValues(aggregate)
			s.decorateUsageBreakdownItem(item, column, rawKey)
			items = append(items, item)
		}
	}
	return items
}

func (s *Server) decorateUsageBreakdownItem(item gin.H, column, rawKey string) {
	switch column {
	case "client_protocol":
		id, _ := strconv.ParseInt(rawKey, 10, 64)
		name := callLogProtocolName(int(id))
		item["key"], item["name"], item["deleted"] = "client-"+rawKey, name, false
	case "provider":
		if rawKey == "" || rawKey == "0" {
			rawKey = "Unknown provider"
		}
		item["key"], item["name"], item["deleted"] = rawKey, rawKey, false
	case "request_model":
		if rawKey == "" || rawKey == "0" {
			rawKey = "Unknown model"
		}
		item["key"], item["name"], item["deleted"] = rawKey, rawKey, false
	case "model_group_id":
		id, _ := strconv.ParseInt(rawKey, 10, 64)
		if id == 0 {
			item["key"], item["name"], item["deleted"] = "none", "No model group", false
			return
		}
		name := s.lookupName("model_groups", id)
		if name == "" {
			name = "Deleted model group"
		}
		item["id"], item["key"], item["name"], item["deleted"] = id, "model-group-"+rawKey, name, s.lookupName("model_groups", id) == ""
	case "upstream_account_id":
		id, _ := strconv.ParseInt(rawKey, 10, 64)
		if id == 0 {
			item["key"], item["name"], item["deleted"] = "none", "No upstream account", false
			return
		}
		name := s.lookupName("upstream_accounts", id)
		if name == "" {
			name = "Deleted upstream account"
		}
		item["id"], item["key"], item["name"], item["deleted"] = id, "upstream-account-"+rawKey, name, s.lookupName("upstream_accounts", id) == ""
	case "user_group_id":
		id, _ := strconv.ParseInt(rawKey, 10, 64)
		name := s.lookupName("user_groups", id)
		if name == "" {
			name = "Deleted user group"
		}
		item["id"], item["key"], item["name"], item["deleted"] = id, "user-group-"+rawKey, name, s.lookupName("user_groups", id) == ""
	case "user_id":
		id, _ := strconv.ParseInt(rawKey, 10, 64)
		name := s.lookupNameColumn("users", id, "username")
		if name == "" {
			name = "Deleted user"
		}
		item["id"], item["key"], item["name"], item["deleted"] = id, "user-"+rawKey, name, s.lookupNameColumn("users", id, "username") == ""
	default:
		item["key"], item["name"], item["deleted"] = rawKey, rawKey, false
	}
}
