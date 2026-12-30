package persistence

import (
	"bufio"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/mattn/go-sqlite3"
	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/migrations"
	"golang.org/x/crypto/bcrypt"
)

type Conn interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

type Store struct {
	DB     *sql.DB
	driver string
}

type transactionConn struct {
	tx    *sql.Tx
	store *Store
}

func (t *transactionConn) Exec(query string, args ...any) (sql.Result, error) {
	if t.store.driver == "postgres" && isInsertWithID(query) {
		rewritten := t.store.rebind(query)
		rewritten = strings.TrimSpace(strings.TrimSuffix(rewritten, ";")) + " RETURNING id"
		var id int64
		err := t.tx.QueryRow(rewritten, args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return pgResult{}, nil
		}
		return pgResult{id: id}, err
	}
	return t.tx.Exec(t.store.rebind(query), args...)
}

func (t *transactionConn) Query(query string, args ...any) (*sql.Rows, error) {
	return t.tx.Query(t.store.rebind(query), args...)
}

func (t *transactionConn) QueryRow(query string, args ...any) *sql.Row {
	return t.tx.QueryRow(t.store.rebind(query), args...)
}

func (s *Store) Exec(query string, args ...any) (sql.Result, error) {
	if s.driver == "postgres" && isInsertWithID(query) {
		rewritten := s.rebind(query)
		rewritten = strings.TrimSpace(strings.TrimSuffix(rewritten, ";")) + " RETURNING id"
		var id int64
		err := s.DB.QueryRow(rewritten, args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return pgResult{}, nil
		}
		return pgResult{id: id}, err
	}
	return s.DB.Exec(s.rebind(query), args...)
}

func (s *Store) Query(query string, args ...any) (*sql.Rows, error) {
	return s.DB.Query(s.rebind(query), args...)
}

func (s *Store) QueryRow(query string, args ...any) *sql.Row {
	return s.DB.QueryRow(s.rebind(query), args...)
}

func (s *Store) Ping() error {
	return s.DB.Ping()
}

type pgResult struct {
	id int64
}

func (r pgResult) LastInsertId() (int64, error) { return r.id, nil }
func (r pgResult) RowsAffected() (int64, error) { return 0, nil }

func isInsertWithID(query string) bool {
	upper := strings.ToUpper(strings.TrimSpace(query))
	return strings.HasPrefix(upper, "INSERT INTO ") && !strings.HasPrefix(upper, "INSERT INTO MIGRATIONS")
}

func (s *Store) rebind(query string) string {
	if s.driver != "postgres" {
		return query
	}
	query = strings.ReplaceAll(query, "INSERT OR IGNORE INTO", "INSERT INTO")
	query = strings.ReplaceAll(query, "INSERT OR REPLACE INTO", "INSERT INTO")
	trimmed := strings.TrimSpace(query)
	if (strings.HasPrefix(strings.ToUpper(trimmed), "INSERT INTO")) && !strings.Contains(strings.ToUpper(trimmed), "ON CONFLICT") {
		trimmed = strings.TrimSuffix(trimmed, ";")
		query = trimmed + " ON CONFLICT DO NOTHING"
	}
	var builder strings.Builder
	index := 1
	for _, char := range query {
		if char == '?' {
			builder.WriteString("$")
			builder.WriteString(strconv.Itoa(index))
			index++
		} else {
			builder.WriteRune(char)
		}
	}
	return builder.String()
}

func Open(cfg config.Config) (*Store, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	if driver == "" {
		driver = "sqlite"
	}
	canonicalDriver := "sqlite"
	dsn := ""
	path := cfg.Database.SQLitePath
	if driver == "postgres" || driver == "postgresql" {
		canonicalDriver = "postgres"
		dsn = cfg.Database.PostgresDSN
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory: %w", err)
		}
		dsn = "file:" + filepath.ToSlash(path) + "?_busy_timeout=10000&_journal_mode=WAL&_foreign_keys=on&_synchronous=NORMAL"
	}
	dbDriver := "sqlite3"
	if canonicalDriver == "postgres" {
		dbDriver = "pgx"
	}
	db, err := sql.Open(dbDriver, dsn)
	if err != nil {
		return nil, err
	}
	if cfg.Database.MaxOpenConnections > 0 {
		db.SetMaxOpenConns(cfg.Database.MaxOpenConnections)
	}
	if cfg.Database.MaxIdleConnections > 0 {
		db.SetMaxIdleConns(cfg.Database.MaxIdleConnections)
	}
	if cfg.Database.ConnectionMaxLifetime > 0 {
		db.SetConnMaxLifetime(cfg.Database.ConnectionMaxLifetime)
	}
	if cfg.Database.ConnectionMaxIdleTime > 0 {
		db.SetConnMaxIdleTime(cfg.Database.ConnectionMaxIdleTime)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	if canonicalDriver == "sqlite" {
		_ = os.Chmod(path, 0o600)
	}
	store := &Store{DB: db, driver: canonicalDriver}
	if err := store.migrate(cfg); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	if s.driver != "postgres" {
		_, _ = s.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	}
	return s.DB.Close()
}

func (s *Store) migrate(cfg config.Config) error {
	scanner := bufio.NewScanner(strings.NewReader(migrations.Schema))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		stmt := strings.TrimSpace(scanner.Text())
		if stmt == "" || strings.HasPrefix(stmt, "--") {
			continue
		}
		lower := strings.ToLower(stmt)
		if strings.HasPrefix(lower, "create table sqlite_sequence") {
			continue
		}
		if s.driver == "postgres" {
			stmt = postgresStatement(stmt)
		}
		switch {
		case strings.HasPrefix(stmt, "CREATE TABLE "):
			stmt = strings.Replace(stmt, "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
		case strings.HasPrefix(stmt, "CREATE UNIQUE INDEX "):
			stmt = strings.Replace(stmt, "CREATE UNIQUE INDEX ", "CREATE UNIQUE INDEX IF NOT EXISTS ", 1)
		case strings.HasPrefix(stmt, "CREATE INDEX "):
			stmt = strings.Replace(stmt, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1)
		}
		if _, err := s.DB.Exec(stmt); err != nil {
			return fmt.Errorf("apply schema: %w: %s", err, stmt)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	txw := &transactionConn{tx: tx, store: s}
	for _, version := range migrations.Versions {
		if _, err := txw.Exec("INSERT INTO migrations(id) VALUES (?) ON CONFLICT DO NOTHING", version); err != nil {
			return fmt.Errorf("insert migration %s: %w", version, err)
		}
	}
	now := nowText()
	var groupID int64
	if err := txw.QueryRow("SELECT id FROM user_groups WHERE name = ?", "Default").Scan(&groupID); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result, err := txw.Exec(`INSERT INTO user_groups
			(name, enabled, max_concurrency, api_key_max_concurrency, token_quota, token_plan_id, note, is_default, created_at, updated_at, model_access_mode)
			VALUES (?, 1, 0, 0, 0, NULL, '', 1, ?, ?, 'legacy')`, "Default", now, now)
		if err != nil {
			return err
		}
		groupID, _ = result.LastInsertId()
	}
	if err := seedPolicies(txw, now); err != nil {
		return fmt.Errorf("seed policies: %w", err)
	}
	if err := seedSettings(txw); err != nil {
		return fmt.Errorf("seed settings: %w", err)
	}
	if err := seedSmartSamples(txw, now); err != nil {
		return fmt.Errorf("seed smart samples: %w", err)
	}
	var userCount int
	if err := txw.QueryRow("SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		return err
	}
	if userCount == 0 {
		password := cfg.Security.InitialAdminPassword
		if password == "" {
			password = "ChangeMe123!"
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		username := cfg.Security.InitialAdminUsername
		if username == "" {
			username = "admin"
		}
		_, err = txw.Exec(`INSERT INTO users
			(username, password_hash, role, user_group_id, note, token_usage_baseline, must_change_password, disabled,
			 failed_login_count, created_at, updated_at)
			VALUES (?, ?, 'admin', ?, '', 0, 0, 0, 0, ?, ?)`,
			username, string(hash), groupID, now, now)
		if err != nil {
			return fmt.Errorf("seed administrator: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit initial migration: %w", err)
	}
	return nil
}

func seedPolicies(conn Conn, now string) error {
	var count int
	if err := conn.QueryRow("SELECT COUNT(*) FROM content_policy_groups").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	rows := []struct {
		name, action, risk, description string
	}{
		{"拦截策略组", "block", "medium", ""},
		{"审计策略组", "audit_only", "medium", ""},
	}
	for _, row := range rows {
		if _, err := conn.Exec(`INSERT INTO content_policy_groups
			(name, action, risk, enabled, description, created_at, updated_at)
			VALUES (?, ?, ?, 1, ?, ?, ?)`, row.name, row.action, row.risk, row.description, now, now); err != nil {
			return err
		}
	}
	return nil
}

func seedSettings(conn Conn) error {
	defaults := map[string]any{
		"content_compliance.settings": map[string]any{
			"enabled": false, "inputMode": "audit", "outputMode": "audit",
			"keywordEnabled": true, "semanticEnabled": false,
		},
		"log.call_retention_days": 30,
		"smart_routing.policy": map[string]any{
			"enabled": false, "fallbackGroupId": 0, "threshold": 0.7,
		},
		"system.latest_release": map[string]any{"version": "v1.8.3"},
	}
	for key, value := range defaults {
		raw, _ := json.Marshal(value)
		if _, err := conn.Exec("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT DO NOTHING", key, string(raw)); err != nil {
			return err
		}
	}
	if _, err := conn.Exec("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT DO NOTHING",
		"security.credential_key", `{"version":1}`); err != nil {
		return err
	}
	return nil
}

func seedSmartSamples(conn Conn, now string) error {
	var count int
	if err := conn.QueryRow("SELECT COUNT(*) FROM smart_route_samples").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	labels := []string{"simple", "complex"}
	for i := 1; i <= 188; i++ {
		label := labels[(i-1)%len(labels)]
		text := fmt.Sprintf("default %s sample %03d", label, i)
		seed := fmt.Sprintf("builtin-%03d", i)
		if _, err := conn.Exec(`INSERT INTO smart_route_samples
			(label, text_ciphertext, normalized_text_ciphertext, vector_dim, remark, seed_key, created_at, updated_at)
			VALUES (?, ?, ?, 0, '', ?, ?, ?)`,
			label, "plain:"+text, "plain:"+text, seed, now, now); err != nil {
			return err
		}
	}
	return nil
}

func nowText() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func HashToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func IsConstraintError(err error) bool {
	var sqliteErr sqlite3.Error
	return errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique
}

var (
	bareNumeric   = regexp.MustCompile(`\bnumeric\b`)
	anyBoolean    = regexp.MustCompile(`(?i)\bboolean\b`)
	anyDatetime   = regexp.MustCompile(`(?i)\bdatetime\b`)
	anyInteger    = regexp.MustCompile(`(?i)\binteger\b`)
	defaultQuoted = regexp.MustCompile(`DEFAULT "([^"]*)"`)
)

func postgresStatement(statement string) string {
	statement = strings.ReplaceAll(statement, "`", `"`)
	statement = strings.ReplaceAll(statement, "integer PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	statement = anyInteger.ReplaceAllString(statement, "BIGINT")
	statement = anyDatetime.ReplaceAllString(statement, "text")
	statement = anyBoolean.ReplaceAllString(statement, "integer")
	statement = strings.ReplaceAll(statement, " blob", " bytea")
	statement = bareNumeric.ReplaceAllString(statement, "integer")
	statement = strings.ReplaceAll(statement, "DEFAULT false", "DEFAULT 0")
	statement = strings.ReplaceAll(statement, "DEFAULT true", "DEFAULT 1")
	statement = strings.ReplaceAll(statement, "DEFAULT FALSE", "DEFAULT 0")
	statement = strings.ReplaceAll(statement, "DEFAULT TRUE", "DEFAULT 1")
	statement = defaultQuoted.ReplaceAllString(statement, "DEFAULT '$1'")
	statement = strings.ReplaceAll(statement, "= TRUE", "= 1")
	return statement
}
