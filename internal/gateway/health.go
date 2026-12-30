package gateway

import (
	"strings"
	"time"
)

func (s *Service) recordUpstreamOutcome(requestID string, item candidate, keyID int64, status int, requestErr error) {
	now := time.Now().UTC()
	success := requestErr == nil && status >= 200 && status < 300
	if !success && requestErr == nil && status != 401 && status != 403 && status != 404 && status != 408 &&
		status != 429 && status < 500 {
		return
	}
	newStatus, reason, cooldown := "available", "recovered", any(nil)
	if !success {
		newStatus = "unavailable"
		switch {
		case requestErr != nil:
			reason = "upstream_unreachable"
		case status == 401 || status == 403:
			reason = "auth_failed"
		case status == 402:
			reason = "quota_exhausted"
		case status == 404:
			reason = "model_unavailable"
		case status == 429:
			reason, newStatus = "rate_limited", "cooldown"
			cooldown = now.Add(time.Minute).Format(time.RFC3339Nano)
		default:
			reason = "upstream_error"
		}
		if status == 408 {
			reason = "upstream_error"
		}
	}
	detail := ""
	if requestErr != nil {
		detail = truncate(requestErr.Error(), 512)
	}
	var previous string
	if keyID > 0 {
		_ = s.store.QueryRow("SELECT health_status FROM upstream_account_keys WHERE id = ?", keyID).Scan(&previous)
	} else {
		_ = s.store.QueryRow("SELECT health_status FROM upstream_account_models WHERE id = ? AND account_id = ?",
			item.AccountModelID, item.AccountID).Scan(&previous)
	}
	if previous == "" {
		previous = "available"
	}
	_, _ = s.store.Exec(`UPDATE upstream_account_models SET health_status = ?, health_reason = ?, health_detail = ?,
		health_checked_at = ?, cooldown_until = ?, last_verified_at = CASE WHEN ? = 'available' THEN ? ELSE last_verified_at END,
		updated_at = ? WHERE id = ? AND account_id = ?`,
		newStatus, reason, detail, now.Format(time.RFC3339Nano), cooldown, newStatus, now.Format(time.RFC3339Nano),
		now.Format(time.RFC3339Nano), item.AccountModelID, item.AccountID)
	if success {
		_, _ = s.store.Exec(`UPDATE upstream_accounts SET health_status = 'available', health_reason = 'recovered',
			health_detail = '', cooldown_until = NULL, health_checked_at = ?, last_verified_at = ?, updated_at = ? WHERE id = ?`,
			now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), item.AccountID)
	} else {
		_, _ = s.store.Exec(`UPDATE upstream_accounts SET health_status = ?, health_reason = ?, health_detail = ?,
			cooldown_until = ?, health_checked_at = ?, updated_at = ? WHERE id = ?`,
			newStatus, reason, detail, cooldown, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), item.AccountID)
	}
	if keyID > 0 {
		_, _ = s.store.Exec(`UPDATE upstream_account_keys SET health_status = ?, health_reason = ?, health_detail = ?,
			cooldown_until = ?, health_checked_at = ?, last_verified_at = CASE WHEN ? = 'available' THEN ? ELSE last_verified_at END,
			updated_at = ? WHERE id = ?`,
			newStatus, reason, detail, cooldown, now.Format(time.RFC3339Nano), newStatus, now.Format(time.RFC3339Nano),
			now.Format(time.RFC3339Nano), keyID)
	}
	targetType := "model"
	targetID := item.AccountModelID
	if keyID > 0 {
		targetType, targetID = "key_model", keyID
	}
	targetName := item.UpstreamModel
	if keyID > 0 {
		var mask string
		if s.store.QueryRow("SELECT credential_mask FROM upstream_account_keys WHERE id = ?", keyID).Scan(&mask) == nil {
			targetName = strings.TrimSpace(mask + " / " + item.UpstreamModel)
		}
	}
	if len(targetName) > 255 {
		targetName = targetName[:255]
	}
	upstreamStatus := any(nil)
	if status > 0 {
		upstreamStatus = status
	}
	if previous == newStatus {
		return
	}
	_, _ = s.store.Exec(`INSERT INTO upstream_health_events
		(occurred_at, account_id, target_type, target_id, target_name, source, previous_status, new_status,
		 reason_code, upstream_status, detail, request_id, cooldown_until, created_at)
		VALUES (?, ?, ?, ?, ?, 'traffic', ?, ?, ?, ?, ?, ?, ?, ?)`,
		now.Format(time.RFC3339Nano), item.AccountID, targetType, targetID, targetName, previous, newStatus,
		reason, upstreamStatus, detail, requestID, cooldown, now.Format(time.RFC3339Nano))
}

func healthReasonForStatus(status int, requestErr error) string {
	if requestErr != nil {
		return "upstream_unreachable"
	}
	switch status {
	case 401, 403:
		return "auth_failed"
	case 402:
		return "quota_exhausted"
	case 404:
		return "model_unavailable"
	case 429:
		return "rate_limited"
	default:
		return "upstream_error"
	}
}
