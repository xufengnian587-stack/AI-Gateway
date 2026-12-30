package gateway

import (
	"database/sql"
	"strconv"
	"time"
)

type quotaState struct {
	PlanID      int64
	PlanName    string
	Period      string
	Limit       int64
	Used        int64
	HasLimit    bool
	WindowStart sql.NullString
	WindowEnd   time.Time
}

func (s *Service) quotaStateForUser(userID, groupID int64) quotaState {
	state := quotaState{}
	if groupID <= 0 {
		_ = s.store.QueryRow("SELECT user_group_id FROM users WHERE id = ?", userID).Scan(&groupID)
	}
	var planID sql.NullInt64
	var groupQuota int64
	_ = s.store.QueryRow("SELECT token_quota, token_plan_id FROM user_groups WHERE id = ?", groupID).Scan(&groupQuota, &planID)
	state.Limit, state.HasLimit = groupQuota, groupQuota > 0
	if planID.Valid {
		_ = s.store.QueryRow("SELECT name, period, token_limit FROM token_plans WHERE id = ?", planID.Int64).
			Scan(&state.PlanName, &state.Period, &state.Limit)
		state.PlanID = planID.Int64
		state.HasLimit = state.Limit > 0
	}
	var total, baseline int64
	var started sql.NullString
	_ = s.store.QueryRow(`SELECT COALESCE((SELECT total_tokens FROM user_usage_totals WHERE user_id = ?),0),
		COALESCE(token_usage_baseline,0), quota_started_at FROM users WHERE id = ?`, userID, userID).
		Scan(&total, &baseline, &started)
	now := time.Now().UTC()
	if state.PlanID > 0 {
		duration := tokenPeriodDuration(state.Period)
		start, parseErr := time.Parse(time.RFC3339Nano, started.String)
		if !started.Valid || parseErr != nil || start.IsZero() {
			start = now
			baseline = total
			_, _ = s.store.Exec("UPDATE users SET token_usage_baseline = ?, quota_started_at = ?, updated_at = ? WHERE id = ?",
				baseline, start.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), userID)
			state.WindowStart = sql.NullString{String: start.Format(time.RFC3339Nano), Valid: true}
		} else {
			state.WindowStart = started
		}
		if duration > 0 && !now.Before(start.Add(duration)) {
			start = now
			baseline = total
			_, _ = s.store.Exec("UPDATE users SET token_usage_baseline = ?, quota_started_at = ?, updated_at = ? WHERE id = ?",
				baseline, start.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), userID)
			state.WindowStart = sql.NullString{String: start.Format(time.RFC3339Nano), Valid: true}
		}
		state.WindowEnd = start.Add(duration)
	}
	state.Used = total - baseline
	if state.Used < 0 {
		state.Used = 0
	}
	return state
}

func tokenPeriodDuration(period string) time.Duration {
	switch period {
	case "6h":
		return 6 * time.Hour
	case "7d":
		return 7 * 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	default:
		return 0
	}
}

func (s *Service) TokenQuotaForUser(userID int64) map[string]any {
	state := s.quotaStateForUser(userID, 0)
	var plan any
	var window any
	if state.PlanID > 0 {
		plan = map[string]any{"id": state.PlanID, "name": state.PlanName, "period": state.Period, "limit": state.Limit}
		remaining := state.Limit - state.Used
		if remaining < 0 {
			remaining = 0
		}
		window = map[string]any{
			"period": state.Period, "enabled": true, "limit": state.Limit,
			"used": strconv.FormatInt(state.Used, 10), "remaining": strconv.FormatInt(remaining, 10),
			"windowStartedAt": state.WindowStart.String, "resetsAt": state.WindowEnd.Format(time.RFC3339Nano),
			"lastResetAt": nil, "exhausted": state.Used >= state.Limit,
		}
	}
	return map[string]any{"plan": plan, "startedAt": nullableQuotaString(state.WindowStart),
		"asOf": time.Now().UTC().Format(time.RFC3339Nano), "window": window}
}

func nullableQuotaString(value sql.NullString) any {
	if value.Valid && value.String != "" {
		return value.String
	}
	return nil
}
