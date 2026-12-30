package httpserver

import (
	"context"
	"net/http/httptest"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) StartBackground(ctx context.Context) {
	probeTimer := time.NewTimer(30 * time.Second)
	cleanupTimer := time.NewTimer(time.Minute)
	defer probeTimer.Stop()
	defer cleanupTimer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-probeTimer.C:
			s.runDueHealthChecks(ctx)
			probeTimer.Reset(time.Minute)
		case <-cleanupTimer.C:
			s.runRetentionCleanup()
			cleanupTimer.Reset(time.Hour)
		}
	}
}

func (s *Server) runDueHealthChecks(ctx context.Context) {
	rows, _ := s.store.Query(`SELECT id, health_check_interval_minutes, health_checked_at
		FROM upstream_accounts WHERE enabled = 1 AND health_check_enabled = 1 ORDER BY id LIMIT 50`)
	if rows == nil {
		return
	}
	due := make([]int64, 0)
	now := time.Now().UTC()
	for rows.Next() {
		var id, interval int64
		var checked string
		if rows.Scan(&id, &interval, &checked) != nil {
			continue
		}
		if interval <= 0 {
			continue
		}
		last, err := time.Parse(time.RFC3339Nano, checked)
		if err != nil || now.Sub(last) >= time.Duration(interval)*time.Minute {
			due = append(due, id)
		}
	}
	_ = rows.Close()
	for _, id := range due {
		select {
		case <-ctx.Done():
			return
		default:
		}
		recorder := httptest.NewRecorder()
		ginContext, _ := gin.CreateTestContext(recorder)
		ginContext.Request = httptest.NewRequest("POST", "/", nil).WithContext(ctx)
		s.probeHealthAccount(ginContext, id)
	}
}

func (s *Server) runRetentionCleanup() {
	retentionDays := 30
	if value := intValue(s.gatewaySettings()["logRetentionDays"]); value > 0 {
		retentionDays = value
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	cutoffText := cutoff.Format(time.RFC3339Nano)
	_, _ = s.store.Exec(`DELETE FROM call_log_attempts WHERE call_log_id IN
		(SELECT id FROM call_logs WHERE started_at_ms < ?)`, cutoff.UnixMilli())
	_, _ = s.store.Exec("DELETE FROM call_logs WHERE started_at_ms < ?", cutoff.UnixMilli())
	_, _ = s.store.Exec("DELETE FROM smart_route_decision_logs WHERE created_at < ?", cutoffText)
	_, _ = s.store.Exec("DELETE FROM content_audits WHERE occurred_at < ?", cutoffText)
	_, _ = s.store.Exec("DELETE FROM content_masking_events WHERE occurred_at < ?", cutoffText)
	_, _ = s.store.Exec("DELETE FROM management_api_audit_logs WHERE occurred_at < ?", cutoffText)
	_, _ = s.store.Exec("DELETE FROM upstream_health_events WHERE occurred_at < ?", cutoffText)
	_, _ = s.store.Exec("DELETE FROM deleted_resource_labels WHERE deleted_at < ?", cutoffText)
	var bodyRetention int
	var raw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'body_audit.settings'").Scan(&raw) == nil {
		var settings struct {
			RetentionDays int `json:"retentionDays"`
		}
		if jsonUnmarshal(raw, &settings) == nil && settings.RetentionDays > 0 {
			bodyRetention = settings.RetentionDays
		}
	}
	if bodyRetention > 0 {
		bodyCutoff := time.Now().UTC().Add(-time.Duration(bodyRetention) * 24 * time.Hour).Format(time.RFC3339Nano)
		_, _ = s.store.Exec("DELETE FROM body_audit_access_events WHERE occurred_at < ?", bodyCutoff)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = s.gateway.DeleteBodyAuditBefore(ctx, bodyCutoff)
		cancel()
	}
	var taskRetention int
	if raw := s.setting("system.task_settings"); raw != "" {
		var settings struct {
			RecordRetentionDays int `json:"recordRetentionDays"`
		}
		if jsonUnmarshal(raw, &settings) == nil {
			taskRetention = settings.RecordRetentionDays
		}
	}
	if taskRetention <= 0 {
		taskRetention = 30
	}
	_, _ = s.store.Exec("DELETE FROM task_records WHERE created_at < ? AND status NOT IN ('pending','running')",
		time.Now().UTC().Add(-time.Duration(taskRetention)*24*time.Hour).Format(time.RFC3339Nano))
	var concurrencyRetention int
	if raw := s.setting("system.task_settings"); raw != "" {
		var settings map[string]any
		if jsonUnmarshal(raw, &settings) == nil {
			concurrencyRetention = intValue(settings["concurrencyRetentionDays"])
		}
	}
	if concurrencyRetention <= 0 {
		concurrencyRetention = 7
	}
	_, _ = s.store.Exec("DELETE FROM concurrency_minutes WHERE minute_ms < ?",
		time.Now().UTC().Add(-time.Duration(concurrencyRetention)*24*time.Hour).UnixMilli())
}
