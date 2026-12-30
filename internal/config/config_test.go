package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAppliesEnvironmentOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := `server:
  listen_address: "127.0.0.1"
  http_port: 8081
database:
  driver: sqlite
  sqlite_path: "` + filepath.Join(dir, "data.db") + `"
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GATEWAY_HTTP_PORT", "18085")
	t.Setenv("AI_GATEWAY_SECURE_COOKIES", "true")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.HTTPPort != 18085 || !cfg.Security.SecureCookies {
		t.Fatalf("environment override was not applied: %+v", cfg)
	}
}
