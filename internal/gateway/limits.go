package gateway

import (
	"math"
	"time"
)

type dimensionLimit struct {
	key   string
	limit int
}

func (s *Service) acquireGlobalRequest(limit, queueSize, timeoutSeconds int) bool {
	if limit <= 0 {
		s.inflight.Add(1)
		return true
	}
	if s.tryAcquireGlobal(limit) {
		return true
	}
	if queueSize <= 0 || s.queued.Add(1) > int64(queueSize) {
		if queueSize > 0 {
			s.queued.Add(-1)
		}
		return false
	}
	defer s.queued.Add(-1)
	timeout := time.Duration(timeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-timer.C:
			return false
		case <-ticker.C:
			if s.tryAcquireGlobal(limit) {
				return true
			}
		}
	}
}

func (s *Service) tryAcquireGlobal(limit int) bool {
	for {
		current := s.inflight.Load()
		if current >= int64(limit) {
			return false
		}
		if s.inflight.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

func (s *Service) acquireDimensions(limits []dimensionLimit) bool {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.dimensionCounts == nil {
		s.dimensionCounts = map[string]int{}
	}
	for _, item := range limits {
		if item.limit > 0 && s.dimensionCounts[item.key] >= item.limit {
			return false
		}
	}
	for _, item := range limits {
		s.dimensionCounts[item.key]++
	}
	return true
}

func (s *Service) releaseDimensions(limits []dimensionLimit) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	for _, item := range limits {
		if current := s.dimensionCounts[item.key]; current <= 1 {
			delete(s.dimensionCounts, item.key)
		} else {
			s.dimensionCounts[item.key] = current - 1
		}
	}
}

func (s *Service) requestLimits(who caller) []dimensionLimit {
	var groupConcurrency, apiKeyConcurrency int
	_ = s.store.QueryRow(`SELECT max_concurrency, api_key_max_concurrency FROM user_groups WHERE id = ?`,
		who.UserGroupID).Scan(&groupConcurrency, &apiKeyConcurrency)
	limits := make([]dimensionLimit, 0, 2)
	if groupConcurrency > 0 {
		limits = append(limits, dimensionLimit{key: "group:" + int64String(who.UserGroupID), limit: groupConcurrency})
	}
	if apiKeyConcurrency > 0 && who.APIKeyID > 0 {
		limits = append(limits, dimensionLimit{key: "api_key:" + int64String(who.APIKeyID), limit: apiKeyConcurrency})
	}
	return limits
}

func (s *Service) accountLimits(item candidate, keyID int64) []dimensionLimit {
	limits := make([]dimensionLimit, 0, 2)
	if item.MaxConcurrency > 0 {
		limits = append(limits, dimensionLimit{key: "account:" + int64String(item.AccountID), limit: item.MaxConcurrency})
	}
	if item.PerKeyConcurrency > 0 && keyID > 0 {
		limits = append(limits, dimensionLimit{key: "account_key:" + int64String(keyID), limit: item.PerKeyConcurrency})
	}
	return limits
}

func int64String(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	digits := [20]byte{}
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		index--
		digits[index] = '-'
	}
	return string(digits[index:])
}

func (s *Service) concurrencyAcquired(accountID int64) {
	s.limitMu.Lock()
	if s.accountActive == nil {
		s.accountActive = map[int64]int{}
		s.accountPeaks = map[int64]int{}
	}
	s.accountActive[accountID]++
	current := s.accountActive[accountID]
	if current > s.accountPeaks[accountID] {
		s.accountPeaks[accountID] = current
	}
	peak := s.accountPeaks[accountID]
	s.limitMu.Unlock()
	minute := time.Now().UTC().Truncate(time.Minute)
	var id int64
	var existingPeak int
	if s.store.QueryRow("SELECT id, peak FROM concurrency_minutes WHERE account_id = ? AND minute_ms = ? LIMIT 1",
		accountID, minute.UnixMilli()).Scan(&id, &existingPeak) == nil {
		if peak > existingPeak {
			_, _ = s.store.Exec("UPDATE concurrency_minutes SET peak = ? WHERE id = ?", peak, id)
		}
	} else {
		_, _ = s.store.Exec(`INSERT INTO concurrency_minutes
			(account_id, minute_ms, peak, busy_seconds, observed_seconds) VALUES (?, ?, ?, 0, 0)`,
			accountID, minute.UnixMilli(), peak)
	}
}

func (s *Service) concurrencyReleased(accountID int64, started time.Time) {
	ended := time.Now().UTC()
	s.limitMu.Lock()
	if s.accountActive[accountID] <= 1 {
		delete(s.accountActive, accountID)
		delete(s.accountPeaks, accountID)
	} else {
		s.accountActive[accountID]--
	}
	s.limitMu.Unlock()
	cursor := started.UTC().Truncate(time.Minute)
	endMinute := ended.UTC().Truncate(time.Minute)
	for !cursor.After(endMinute) {
		start := cursor
		if started.After(start) {
			start = started
		}
		next := cursor.Add(time.Minute)
		end := ended
		if next.Before(end) {
			end = next
		}
		overlap := end.Sub(start).Seconds()
		if overlap < 0 {
			overlap = 0
		}
		var id int64
		var peak, busy, observed float64
		if s.store.QueryRow("SELECT id, peak, busy_seconds, observed_seconds FROM concurrency_minutes WHERE account_id = ? AND minute_ms = ? LIMIT 1",
			accountID, cursor.UnixMilli()).Scan(&id, &peak, &busy, &observed) == nil {
			elapsed := time.Since(cursor).Seconds()
			if elapsed > 60 {
				elapsed = 60
			}
			if observed < elapsed {
				observed = elapsed
			}
			busy = math.Min(peak*math.Max(observed, overlap), busy+overlap)
			_, _ = s.store.Exec("UPDATE concurrency_minutes SET busy_seconds = ?, observed_seconds = ? WHERE id = ?", busy, observed, id)
		} else {
			elapsed := time.Since(cursor).Seconds()
			if elapsed > 60 {
				elapsed = 60
			}
			_, _ = s.store.Exec(`INSERT INTO concurrency_minutes
				(account_id, minute_ms, peak, busy_seconds, observed_seconds) VALUES (?, ?, 1, ?, ?)`,
				accountID, cursor.UnixMilli(), math.Min(overlap, elapsed), elapsed)
		}
		cursor = cursor.Add(time.Minute)
	}
}
