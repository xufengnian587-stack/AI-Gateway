package gateway

import "strings"

func (s *Service) modelAllowedForGroup(groupID int64, model string, direct bool) bool {
	if direct || groupID <= 0 {
		return true
	}
	var mode string
	if s.store.QueryRow("SELECT COALESCE(model_access_mode, 'legacy') FROM user_groups WHERE id = ?", groupID).Scan(&mode) != nil {
		return true
	}
	if mode != "groups" && mode != "groups_and_auto" {
		return true
	}
	if mode == "groups_and_auto" {
		if policy, ok := s.loadSmartRoutingPolicy(); ok && strings.TrimSpace(policy.AutoModelName) == model {
			return true
		}
	}
	var count int
	_ = s.store.QueryRow(`SELECT COUNT(*) FROM user_group_model_groups ug
		JOIN model_groups g ON g.id = ug.model_group_id
		LEFT JOIN model_group_members m ON m.model_group_id = g.id
		WHERE ug.user_group_id = ? AND (g.name = ? OR m.request_model_name = ?)`, groupID, model, model).Scan(&count)
	return count > 0
}

func (s *Service) ModelAllowedForGroup(groupID int64, model string) bool {
	return s.modelAllowedForGroup(groupID, model, false)
}
