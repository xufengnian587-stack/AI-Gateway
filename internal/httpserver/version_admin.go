package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type versionRelease struct {
	Version     string `json:"version"`
	PublishedAt string `json:"publishedAt"`
	Notes       string `json:"notes"`
	URL         string `json:"url"`
	FetchedAt   string `json:"fetchedAt"`
}

func (s *Server) versionUpdate(c *gin.Context) {
	cached := versionRelease{}
	var cachedRaw string
	if s.store.QueryRow("SELECT value FROM settings WHERE key = 'system.version_update'").Scan(&cachedRaw) == nil {
		_ = json.Unmarshal([]byte(cachedRaw), &cached)
	}
	fetchedAt, _ := time.Parse(time.RFC3339, cached.FetchedAt)
	if c.Query("refresh") == "true" || fetchedAt.IsZero() || time.Since(fetchedAt) > 10*time.Minute {
		if latest, err := fetchLatestGatewayRelease(c.Request.Context()); err == nil {
			cached = latest
			_ = s.setSetting("system.version_update", cached)
		}
	}
	if cached.Version == "" {
		cached = versionRelease{Version: "v1.8.3", PublishedAt: "2026-12-18T08:09:25Z",
			Notes: "AI Gateway v1.8.3", URL: "https://github.com/xufengnian587-stack/AI-Gateway/releases/tag/v1.8.3",
			FetchedAt: nowRFC3339()}
	}
	c.JSON(http.StatusOK, gin.H{"currentVersion": "v1.8.3",
		"hasUpdate": compareVersions(cached.Version, "v1.8.3") > 0, "release": cached})
}

func fetchLatestGatewayRelease(parent context.Context) (versionRelease, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/xufengnian587-stack/AI-Gateway/releases/latest", nil)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "AI-Gateway/v1.8.3")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return versionRelease{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return versionRelease{}, fmt.Errorf("release service returned HTTP %d", response.StatusCode)
	}
	var release struct {
		TagName     string `json:"tag_name"`
		PublishedAt string `json:"published_at"`
		Body        string `json:"body"`
		HTMLURL     string `json:"html_url"`
		Draft       bool   `json:"draft"`
		Prerelease  bool   `json:"prerelease"`
	}
	if json.Unmarshal(raw, &release) != nil || release.TagName == "" || release.Draft || release.Prerelease {
		return versionRelease{}, fmt.Errorf("release service returned an invalid response")
	}
	return versionRelease{Version: release.TagName, PublishedAt: release.PublishedAt, Notes: release.Body,
		URL: release.HTMLURL, FetchedAt: nowRFC3339()}, nil
}

func compareVersions(left, right string) int {
	leftParts := strings.Split(strings.TrimPrefix(left, "v"), ".")
	rightParts := strings.Split(strings.TrimPrefix(right, "v"), ".")
	for index := 0; index < len(leftParts) || index < len(rightParts); index++ {
		var leftValue, rightValue int
		if index < len(leftParts) {
			leftValue, _ = strconv.Atoi(leftParts[index])
		}
		if index < len(rightParts) {
			rightValue, _ = strconv.Atoi(rightParts[index])
		}
		if leftValue > rightValue {
			return 1
		}
		if leftValue < rightValue {
			return -1
		}
	}
	return 0
}
