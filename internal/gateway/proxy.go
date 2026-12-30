package gateway

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

func (s *Service) upstreamProxyClient(settings map[string]any) *http.Client {
	proxySettings, _ := settings["upstreamProxy"].(map[string]any)
	rawURL := strings.TrimSpace(stringValue(proxySettings["url"]))
	if rawURL == "" {
		return nil
	}
	proxyURL, err := url.Parse(rawURL)
	if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
		return nil
	}
	username := stringValue(proxySettings["username"])
	password := ""
	var encrypted string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'gateway.upstream_proxy_credential'").Scan(&encrypted) == nil && encrypted != "" {
		candidates := []string{encrypted}
		var unquoted string
		if json.Unmarshal([]byte(encrypted), &unquoted) == nil {
			candidates = append(candidates, unquoted)
		}
		for _, candidate := range candidates {
			if plain, decryptErr := s.vault.DecryptString(candidate); decryptErr == nil {
				password = plain
				break
			}
		}
	}
	if username != "" {
		proxyURL.User = url.UserPassword(username, password)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.ForceAttemptHTTP2 = s.cfg.Upstream.HTTP2
	return &http.Client{Transport: transport}
}
