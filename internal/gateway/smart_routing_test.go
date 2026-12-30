package gateway

import (
	"path/filepath"
	"testing"

	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

func TestTextSimilarityAndRequestText(t *testing.T) {
	if got := textSimilarity("summarize this short email", "summarize the short email"); got < 0.5 {
		t.Fatalf("similar text score = %v", got)
	}
	if got := textSimilarity("translate a paragraph", "prove this theorem step by step"); got >= 0.1 {
		t.Fatalf("unrelated text score = %v", got)
	}
	payload := map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "hello"},
		}},
	}}
	if got := requestText(payload); got != "hello" {
		t.Fatalf("requestText = %q", got)
	}
}

func TestApplySmartRoutingSelectsGroupAndRecordsDecision(t *testing.T) {
	cfg := config.Default()
	dir := t.TempDir()
	cfg.Database.SQLitePath = filepath.Join(dir, "gateway.db")
	store, err := persistence.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := "2026-01-01T00:00:00Z"
	for _, row := range []struct {
		label, text string
	}{
		{"simple", "summarize this short email"},
		{"complex", "prove this theorem step by step and explain the full derivation"},
	} {
		if _, err := store.Exec(`INSERT INTO smart_route_samples
			(label, text_ciphertext, normalized_text_ciphertext, remark, created_at, updated_at)
			VALUES (?, ?, ?, '', ?, ?)`, row.label, "plain:"+row.text, "plain:"+row.text, now, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, group := range []struct {
		id   int64
		text string
	}{
		{101, "cheap-model"},
		{102, "reasoning-model"},
	} {
		if _, err := store.Exec(`INSERT INTO model_groups (id, name, protocol_type, note, created_at, updated_at)
			VALUES (?, ?, 'text', '', ?, ?)`, group.id, group.text, now, now); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Exec(`INSERT INTO model_group_members (model_group_id, request_model_name, sort)
			VALUES (?, ?, 1)`, group.id, group.text); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Exec(`UPDATE settings SET value = ? WHERE key = 'smart_routing.policy'`,
		`{"enabled":true,"routingMode":"local_vector","autoModelName":"auto","simpleModelGroupID":101,`+
			`"complexModelGroupID":102,"routeThreshold":0.2,"minimumConfidenceMargin":0.05}`); err != nil {
		t.Fatal(err)
	}
	service := &Service{store: store}
	simple := service.applySmartRouting("simple-request", "auto",
		map[string]any{"messages": []any{map[string]any{"role": "user", "content": "summarize this short email"}}})
	if simple.Model != "cheap-model" || simple.SelectedGroupID != 101 {
		t.Fatalf("simple decision = %+v", simple)
	}
	complex := service.applySmartRouting("complex-request", "auto",
		map[string]any{"messages": []any{map[string]any{"role": "user", "content": "prove this theorem step by step and explain the full derivation"}}})
	if complex.Model != "reasoning-model" || complex.SelectedGroupID != 102 {
		t.Fatalf("complex decision = %+v", complex)
	}
	var count int
	if err := store.QueryRow(`SELECT COUNT(*) FROM smart_route_decision_logs`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("decision log count = %d, err = %v", count, err)
	}
}
