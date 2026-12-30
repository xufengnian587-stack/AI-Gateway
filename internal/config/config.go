package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Server struct {
	ListenAddress   string        `yaml:"listen_address"`
	HTTPPort        int           `yaml:"http_port"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

type Logging struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type Database struct {
	Driver                string        `yaml:"driver"`
	SQLitePath            string        `yaml:"sqlite_path"`
	PostgresDSN           string        `yaml:"postgres_dsn"`
	MaxOpenConnections    int           `yaml:"max_open_connections"`
	MaxIdleConnections    int           `yaml:"max_idle_connections"`
	ConnectionMaxLifetime time.Duration `yaml:"connection_max_lifetime"`
	ConnectionMaxIdleTime time.Duration `yaml:"connection_max_idle_time"`
	ConnectionTimeout     time.Duration `yaml:"connection_timeout"`
}

type Security struct {
	CredentialKeyPath     string            `yaml:"credential_key_path"`
	CredentialKeys        map[string]string `yaml:"credential_keys"`
	ActiveCredentialKeyID string            `yaml:"active_credential_key_id"`
	SecureCookies         bool              `yaml:"secure_cookies"`
	InitialAdminUsername  string            `yaml:"initial_admin_username"`
	InitialAdminPassword  string            `yaml:"initial_admin_password"`
}

type Elasticsearch struct {
	URLs          []string      `yaml:"urls"`
	Username      string        `yaml:"username"`
	Password      string        `yaml:"password"`
	APIKey        string        `yaml:"api_key"`
	IndexPrefix   string        `yaml:"index_prefix"`
	Workers       int           `yaml:"workers"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	BulkMaxBytes  int           `yaml:"bulk_max_bytes"`
	QueueMaxBytes int           `yaml:"queue_max_bytes"`
	CACertPath    string        `yaml:"ca_cert_path"`
	Enabled       bool          `yaml:"enabled"`
}

type DecisionService struct {
	BaseURL    string `yaml:"base_url"`
	APIKey     string `yaml:"api_key"`
	Model      string `yaml:"model"`
	CACertPath string `yaml:"ca_cert_path"`
}

type Upstream struct {
	HTTP2 bool `yaml:"http2"`
}

type Config struct {
	Server          Server          `yaml:"server"`
	Logging         Logging         `yaml:"logging"`
	Database        Database        `yaml:"database"`
	Security        Security        `yaml:"security"`
	Elasticsearch   Elasticsearch   `yaml:"elasticsearch"`
	DecisionService DecisionService `yaml:"decision_service"`
	Upstream        Upstream        `yaml:"upstream"`
}

func Default() Config {
	return Config{
		Server:  Server{ListenAddress: "0.0.0.0", HTTPPort: 8081, ShutdownTimeout: 15 * time.Second},
		Logging: Logging{Level: "info", Format: "text"},
		Database: Database{
			Driver:                "sqlite",
			SQLitePath:            "/opt/ai-gateway/data/db/ai-gateway.db",
			MaxOpenConnections:    20,
			MaxIdleConnections:    5,
			ConnectionMaxLifetime: 30 * time.Minute,
			ConnectionMaxIdleTime: 5 * time.Minute,
			ConnectionTimeout:     10 * time.Second,
		},
		Security: Security{
			CredentialKeyPath:    "/opt/ai-gateway/data/security/credential.key",
			InitialAdminUsername: "admin",
		},
		Elasticsearch: Elasticsearch{Workers: 2, FlushInterval: time.Second, BulkMaxBytes: 5 << 20, QueueMaxBytes: 32 << 20},
		Upstream:      Upstream{HTTP2: true},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config file: %w", err)
	}
	if len(raw) > 1<<20 {
		return cfg, errors.New("config file exceeds 1 MiB")
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode config file: %w", err)
	}
	applyEnvironment(&cfg)
	if cfg.Database.SQLitePath != "" && !filepath.IsAbs(cfg.Database.SQLitePath) {
		if abs, err := filepath.Abs(cfg.Database.SQLitePath); err == nil {
			cfg.Database.SQLitePath = abs
		}
	}
	if cfg.Security.InitialAdminUsername == "" {
		cfg.Security.InitialAdminUsername = "admin"
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	if c.Server.HTTPPort < 1 || c.Server.HTTPPort > 65535 {
		return errors.New("server.http_port must be between 1 and 65535")
	}
	if strings.TrimSpace(c.Server.ListenAddress) == "" {
		return errors.New("server.listen_address is required")
	}
	switch strings.ToLower(c.Database.Driver) {
	case "", "sqlite":
		if strings.TrimSpace(c.Database.SQLitePath) == "" {
			return errors.New("database.sqlite_path is required")
		}
	case "postgres", "postgresql":
		if strings.TrimSpace(c.Database.PostgresDSN) == "" {
			return errors.New("database.postgres_dsn is required")
		}
	default:
		return fmt.Errorf("unsupported database driver %q", c.Database.Driver)
	}
	return nil
}

func applyEnvironment(c *Config) {
	setString("AI_GATEWAY_LISTEN_ADDRESS", &c.Server.ListenAddress)
	setInt("AI_GATEWAY_HTTP_PORT", &c.Server.HTTPPort)
	setString("AI_GATEWAY_LOG_FORMAT", &c.Logging.Format)
	setString("AI_GATEWAY_DATABASE_DRIVER", &c.Database.Driver)
	setString("AI_GATEWAY_DATABASE_SQLITE_PATH", &c.Database.SQLitePath)
	setString("AI_GATEWAY_DATABASE_POSTGRES_DSN", &c.Database.PostgresDSN)
	setInt("AI_GATEWAY_DATABASE_MAX_OPEN_CONNECTIONS", &c.Database.MaxOpenConnections)
	setInt("AI_GATEWAY_DATABASE_MAX_IDLE_CONNECTIONS", &c.Database.MaxIdleConnections)
	setDuration("AI_GATEWAY_DATABASE_CONNECTION_MAX_LIFETIME", &c.Database.ConnectionMaxLifetime)
	setDuration("AI_GATEWAY_DATABASE_CONNECTION_MAX_IDLE_TIME", &c.Database.ConnectionMaxIdleTime)
	setDuration("AI_GATEWAY_DATABASE_CONNECTION_TIMEOUT", &c.Database.ConnectionTimeout)
	setString("AI_GATEWAY_CREDENTIAL_KEY_PATH", &c.Security.CredentialKeyPath)
	setString("AI_GATEWAY_ACTIVE_CREDENTIAL_KEY_ID", &c.Security.ActiveCredentialKeyID)
	setString("AI_GATEWAY_INITIAL_ADMIN_USERNAME", &c.Security.InitialAdminUsername)
	setString("AI_GATEWAY_INITIAL_ADMIN_PASSWORD", &c.Security.InitialAdminPassword)
	setBool("AI_GATEWAY_SECURE_COOKIES", &c.Security.SecureCookies)
	setBool("AI_GATEWAY_UPSTREAM_HTTP2", &c.Upstream.HTTP2)
	setDuration("AI_GATEWAY_GRACEFUL_SHUTDOWN", &c.Server.ShutdownTimeout)
	setInt("AI_GATEWAY_ELASTICSEARCH_WORKERS", &c.Elasticsearch.Workers)
	setDuration("AI_GATEWAY_ELASTICSEARCH_FLUSH_INTERVAL", &c.Elasticsearch.FlushInterval)
	setInt("AI_GATEWAY_ELASTICSEARCH_BULK_MAX_BYTES", &c.Elasticsearch.BulkMaxBytes)
	setInt("AI_GATEWAY_ELASTICSEARCH_QUEUE_MAX_BYTES", &c.Elasticsearch.QueueMaxBytes)
	setString("AI_GATEWAY_ELASTICSEARCH_CA_CERT_PATH", &c.Elasticsearch.CACertPath)
	setString("AI_GATEWAY_DECISION_SERVICE_LAYA_CA_CERT_PATH", &c.DecisionService.CACertPath)
	if v, ok := os.LookupEnv("AI_GATEWAY_CREDENTIAL_KEYS"); ok && strings.TrimSpace(v) != "" {
		c.Security.CredentialKeys = map[string]string{}
		for _, item := range strings.Split(v, ",") {
			id, key, found := strings.Cut(item, "=")
			if found {
				c.Security.CredentialKeys[strings.TrimSpace(id)] = strings.TrimSpace(key)
			}
		}
	}
	if proxy := strings.TrimSpace(os.Getenv("AI_GATEWAY_HTTPS_PROXY")); proxy != "" {
		_ = os.Setenv("HTTPS_PROXY", proxy)
	}
}

func setString(name string, target *string) {
	if value, ok := os.LookupEnv(name); ok {
		*target = value
	}
}

func setInt(name string, target *int) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return
	}
	if parsed, err := strconv.Atoi(value); err == nil {
		*target = parsed
	}
}

func setBool(name string, target *bool) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return
	}
	if parsed, err := strconv.ParseBool(value); err == nil {
		*target = parsed
	}
}

func setDuration(name string, target *time.Duration) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return
	}
	if parsed, err := time.ParseDuration(value); err == nil {
		*target = parsed
	}
}
