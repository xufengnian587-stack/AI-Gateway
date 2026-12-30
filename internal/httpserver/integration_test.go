package httpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

func TestGatewayAdminFlow(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/models":
			_, _ = io.WriteString(response, `{"object":"list","data":[{"id":"mock-chat","object":"model"}]}`)
		case "/v1/chat/completions":
			if request.Header.Get("Authorization") != "Bearer sk-upstream" {
				http.Error(response, "missing upstream credential", http.StatusUnauthorized)
				return
			}
			upstreamCalls.Add(1)
			_, _ = io.WriteString(response, `{"id":"chatcmpl-test","object":"chat.completion","model":"mock-chat",
				"choices":[{"index":0,"message":{"role":"assistant","content":"mock reply"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}`)
		default:
			http.NotFound(response, request)
		}
	}))
	defer upstream.Close()

	directory := t.TempDir()
	cfg := config.Default()
	cfg.Database.SQLitePath = filepath.Join(directory, "gateway.db")
	cfg.Security.CredentialKeyPath = filepath.Join(directory, "credential.key")
	cfg.Security.InitialAdminUsername = "admin"
	cfg.Security.InitialAdminPassword = "test-admin-password"
	store, err := persistence.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := auth.OpenVault(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gateway := New(cfg, store, vault, slog.New(slog.NewTextHandler(io.Discard, nil)))
	server := httptest.NewServer(gateway.Handler())
	defer server.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	csrf := requestCSRF(t, client, server.URL)
	status, _ := requestJSON(t, client, http.MethodPost, server.URL+"/api/v1/auth/login", csrf,
		map[string]any{"username": "admin", "password": "test-admin-password"})
	if status != http.StatusOK {
		t.Fatalf("login status = %d", status)
	}
	parsedURL, _ := url.Parse(server.URL)
	for _, cookie := range jar.Cookies(parsedURL) {
		if cookie.Name == auth.CSRFCookieName {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("login did not issue a session CSRF token")
	}
	importTestLicense(t, client, server.URL, csrf)
	status, gatewaySettings := requestJSON(t, client, http.MethodPut, server.URL+"/api/v1/admin/gateway-settings", csrf,
		map[string]any{"upstreamProxy": map[string]any{
			"url": "http://127.0.0.1:3128", "username": "proxy-user", "credential": "proxy-secret",
		}})
	proxyView, _ := gatewaySettings["upstreamProxy"].(map[string]any)
	if status != http.StatusOK || proxyView["credentialConfigured"] != true {
		t.Fatalf("save proxy settings = %d %#v", status, gatewaySettings)
	}
	var encryptedProxyCredential string
	if err := store.QueryRow("SELECT value FROM settings WHERE key = 'gateway.upstream_proxy_credential'").
		Scan(&encryptedProxyCredential); err != nil {
		t.Fatal(err)
	}
	plainProxyCredential, err := vault.DecryptString(encryptedProxyCredential)
	if err != nil || plainProxyCredential != "proxy-secret" {
		t.Fatalf("proxy credential was double encoded: %q, %v", plainProxyCredential, err)
	}
	status, _ = requestJSON(t, client, http.MethodPost, server.URL+"/api/v1/admin/upstream-accounts", "invalid",
		map[string]any{"name": "Rejected", "provider": "openai"})
	if status != http.StatusForbidden {
		t.Fatalf("invalid admin CSRF status = %d, want 403", status)
	}

	status, upstreamView := requestJSON(t, client, http.MethodPost, server.URL+"/api/v1/admin/upstream-accounts", csrf,
		map[string]any{
			"name": "Mock", "provider": "openai", "accountType": "api_key", "protocolType": "text",
			"credential": "sk-upstream", "serviceBaseURL": upstream.URL + "/v1",
			"validationProtocol": "text", "validationModel": "mock-chat",
			"models": []any{map[string]any{
				"protocolType": "text", "requestModelName": "mock-chat",
				"upstreamModelName": "mock-chat", "enabled": true,
			}},
		})
	if status != http.StatusCreated {
		listStatus, listed := requestJSON(t, client, http.MethodGet,
			server.URL+"/api/v1/admin/upstream-accounts?page=1&pageSize=1", csrf, nil)
		t.Fatalf("create upstream status = %d: %#v; list = %d %#v", status, upstreamView, listStatus, listed)
	}
	status, groupView := requestJSON(t, client, http.MethodPost, server.URL+"/api/v1/admin/model-groups", csrf,
		map[string]any{"name": "Mock Group", "protocolType": "text", "models": []string{"mock-chat"}})
	if status != http.StatusCreated {
		t.Fatalf("create model group status = %d: %#v", status, groupView)
	}
	status, keyView := requestJSON(t, client, http.MethodPost, server.URL+"/api/v1/console/api-keys", csrf,
		map[string]any{"name": "integration"})
	apiKey, _ := keyView["apiKey"].(string)
	if status != http.StatusCreated || !strings.HasPrefix(apiKey, "sk-") {
		t.Fatalf("create API key status = %d: %#v", status, keyView)
	}

	body, _ := json.Marshal(map[string]any{
		"model": "mock-chat", "stream": false,
		"messages": []any{map[string]any{"role": "user", "content": "hello"}},
	})
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/chat/completions", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+apiKey)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !bytes.Contains(raw, []byte("mock reply")) {
		t.Fatalf("gateway response = %d %s", response.StatusCode, raw)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls.Load())
	}
	status, logs := requestJSON(t, client, http.MethodGet,
		server.URL+"/api/v1/admin/call-logs?page=1&pageSize=10", csrf, nil)
	items, _ := logs["items"].([]any)
	if status != http.StatusOK || len(items) != 1 {
		t.Fatalf("call logs status = %d: %#v", status, logs)
	}
	if calls := upstreamCalls.Load(); calls != 1 {
		t.Fatalf("upstream calls after log query = %d", calls)
	}
}

func TestRouteHelpers(t *testing.T) {
	if compareVersions("v1.9.0", "v1.8.3") <= 0 || compareVersions("v1.8.3", "v1.8.3") != 0 {
		t.Fatal("version comparison is incorrect")
	}
	if validateModelGroup("text", []string{"model-a", "model-a"}) == "" {
		t.Fatal("duplicate models were accepted")
	}
	if validateModelGroup("embedding", []string{"embed"}) != "" {
		t.Fatal("valid embedding model group was rejected")
	}
}

func requestCSRF(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	response, err := client.Get(baseURL + "/api/v1/auth/csrf")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("csrf status = %d", response.StatusCode)
	}
	token := response.Header.Get("X-CSRF-Token")
	if token == "" {
		t.Fatal("csrf response has no token")
	}
	return token
}

func requestJSON(t *testing.T, client *http.Client, method, target, csrf string, payload any) (int, map[string]any) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	request, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	result := map[string]any{}
	_ = json.Unmarshal(raw, &result)
	return response.StatusCode, result
}
