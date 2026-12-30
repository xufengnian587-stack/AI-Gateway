package persistence

import (
	"path/filepath"
	"testing"

	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
)

func TestOpenCreatesPortableBaseline(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.SQLitePath = filepath.Join(dir, "ai-gateway.db")
	cfg.Security.CredentialKeyPath = filepath.Join(dir, "credential.key")
	cfg.Security.InitialAdminPassword = "strongpass"
	store, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	checks := []struct {
		query string
		want  int
	}{
		{`SELECT COUNT(*) FROM sqlite_master WHERE type='table'`, 46},
		{`SELECT COUNT(*) FROM migrations`, 44},
		{`SELECT COUNT(*) FROM users`, 1},
		{`SELECT COUNT(*) FROM user_groups`, 1},
		{`SELECT COUNT(*) FROM content_policy_groups`, 2},
		{`SELECT COUNT(*) FROM smart_route_samples`, 188},
	}
	for _, check := range checks {
		var got int
		if err := store.DB.QueryRow(check.query).Scan(&got); err != nil {
			t.Fatalf("%s: %v", check.query, err)
		}
		if got != check.want {
			t.Fatalf("%s = %d, want %d", check.query, got, check.want)
		}
	}
	second, err := Open(cfg)
	if err != nil {
		t.Fatalf("reopen must be idempotent: %v", err)
	}
	_ = second.Close()
}
