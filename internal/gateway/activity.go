package gateway

type ActiveUser struct {
	UserID  int64
	GroupID int64
	Current int
	Models  map[string]int
}

type RuntimeSnapshot struct {
	ActiveEntries   []ActiveUser
	Streaming       int
	CurrentRequests int
	Waiting         int
	AccountCurrent  map[int64]int
	GroupCurrent    map[int64]int
}

func (s *Service) trackActive(userID, groupID int64, model string, streaming bool) func() {
	s.activityMu.Lock()
	if s.activeModels == nil {
		s.activeModels = map[int64]map[string]int{}
		s.activeGroups = map[int64]int64{}
		s.groupActivity = map[int64]int{}
	}
	if s.activeModels[userID] == nil {
		s.activeModels[userID] = map[string]int{}
	}
	s.activeModels[userID][model]++
	s.activeGroups[userID] = groupID
	s.groupActivity[groupID]++
	s.activityMu.Unlock()
	if streaming {
		s.activeStreaming.Add(1)
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		s.activityMu.Lock()
		if models := s.activeModels[userID]; models != nil {
			if models[model] <= 1 {
				delete(models, model)
			} else {
				models[model]--
			}
			if len(models) == 0 {
				delete(s.activeModels, userID)
				delete(s.activeGroups, userID)
			}
		}
		if s.groupActivity[groupID] <= 1 {
			delete(s.groupActivity, groupID)
		} else {
			s.groupActivity[groupID]--
		}
		s.activityMu.Unlock()
		if streaming {
			s.activeStreaming.Add(-1)
		}
	}
}

func (s *Service) RuntimeSnapshot() RuntimeSnapshot {
	snapshot := RuntimeSnapshot{Streaming: int(s.activeStreaming.Load()),
		CurrentRequests: int(s.inflight.Load()), Waiting: int(s.queued.Load()),
		AccountCurrent: map[int64]int{}, GroupCurrent: map[int64]int{}}
	s.activityMu.Lock()
	for userID, models := range s.activeModels {
		entry := ActiveUser{UserID: userID, GroupID: s.activeGroups[userID], Models: map[string]int{}}
		for model, count := range models {
			entry.Current += count
			entry.Models[model] = count
		}
		snapshot.ActiveEntries = append(snapshot.ActiveEntries, entry)
	}
	for groupID, count := range s.groupActivity {
		snapshot.GroupCurrent[groupID] = count
	}
	s.activityMu.Unlock()
	s.limitMu.Lock()
	for key, count := range s.dimensionCounts {
		if len(key) > len("account:") && key[:len("account:")] == "account:" {
			var id int64
			for _, char := range key[len("account:"):] {
				id = id*10 + int64(char-'0')
			}
			snapshot.AccountCurrent[id] = count
		}
	}
	s.limitMu.Unlock()
	return snapshot
}
