package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/internal/httpserver"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

const version = "v1.8.3"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "reset-admin-mfa":
			os.Exit(runResetMFA(os.Args[2:]))
		case "reset-admin-password":
			os.Exit(runResetPassword(os.Args[2:]))
		}
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("ai-gateway", flag.ContinueOnError)
	configPath := flags.String("config", "/etc/ai-gateway/config.yaml", "path to a YAML configuration file")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	logger := newLogger(cfg)
	vault, err := auth.OpenVault(cfg)
	if err != nil {
		logger.Error("initialize credential vault", "error", err)
		return 1
	}
	store, err := persistence.Open(cfg)
	if err != nil {
		logger.Error("initialize database", "error", err)
		return 1
	}
	defer store.Close()
	server := httpserver.New(cfg, store, vault, logger)
	backgroundContext, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	go server.StartBackground(backgroundContext)
	httpServer := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.Server.ListenAddress, cfg.Server.HTTPPort),
		Handler:           server.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		logger.Info("product edition initialized", "edition", "community")
		if !cfg.Security.SecureCookies {
			logger.Warn("secure cookies disabled; restrict HTTP access to a trusted network")
		}
		logger.Info("server started", "listen_address", cfg.Server.ListenAddress, "http_port", cfg.Server.HTTPPort)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "error", err)
			os.Exit(1)
		}
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	stopBackground()
	timeout := cfg.Server.ShutdownTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		return 1
	}
	return 0
}

func newLogger(cfg config.Config) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.Logging.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	options := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(cfg.Logging.Format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stdout, options))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, options))
}

func commandFlags(args []string) (string, error) {
	flags := flag.NewFlagSet("ai-gateway", flag.ContinueOnError)
	path := flags.String("config", "/etc/ai-gateway/config.yaml", "path to a YAML configuration file")
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	if flags.NArg() > 0 {
		return "", errors.New("unexpected positional arguments")
	}
	return *path, nil
}

func runResetMFA(args []string) int {
	path, err := commandFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	store, err := persistence.Open(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer store.Close()
	result, err := store.DB.Exec("DELETE FROM user_mfa_totp WHERE user_id IN (SELECT id FROM users WHERE role = 'admin')")
	if err != nil {
		fmt.Fprintln(os.Stderr, "administrator MFA reset failed")
		return 1
	}
	count, _ := result.RowsAffected()
	if count == 0 {
		fmt.Println("administrator MFA was not configured")
	} else {
		fmt.Println("administrator MFA reset")
	}
	return 0
}

func runResetPassword(args []string) int {
	path, err := commandFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	store, err := persistence.Open(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer store.Close()
	reader := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, "New administrator password: ")
	first, _ := reader.ReadString('\n')
	fmt.Fprint(os.Stderr, "Repeat administrator password: ")
	second, _ := reader.ReadString('\n')
	first, second = strings.TrimSpace(first), strings.TrimSpace(second)
	if first == "" || first != second {
		fmt.Fprintln(os.Stderr, "administrator password mismatch or empty")
		return 1
	}
	hash, err := auth.HashPassword(first)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var id int64
	err = store.DB.QueryRow("SELECT id FROM users WHERE role = 'admin' ORDER BY id LIMIT 1").Scan(&id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "administrator not found")
		return 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := store.DB.Exec("UPDATE users SET password_hash = ?, must_change_password = 0, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?", hash, now, id); err != nil {
		fmt.Fprintln(os.Stderr, "administrator password reset failed")
		return 1
	}
	_, _ = store.DB.Exec("DELETE FROM sessions WHERE user_id = ?", id)
	fmt.Println("administrator password reset")
	return 0
}
