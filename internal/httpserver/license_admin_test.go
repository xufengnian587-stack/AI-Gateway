package httpserver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestVerifyLicense(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := licensePayload{
		SerialNo: "integration-1", Corporation: "Example", Product: "AI Gateway",
		LicenseEdition: "enterprise", LicenseVersion: "v1.8.3",
		ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339), MachineCode: "machine-a",
	}
	raw, err := signLicenseForTest(payload, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := verifyLicense(string(raw), "machine-a", publicKey); status != "valid" {
		t.Fatalf("valid license status = %q", status)
	}
	if status, _ := verifyLicense(string(raw), "machine-b", publicKey); status != "invalid" {
		t.Fatalf("machine mismatch status = %q", status)
	}
	if status, _ := verifyLicense(strings.Replace(string(raw), "Example", "Tampered", 1), "machine-a", publicKey); status != "invalid" {
		t.Fatalf("tampered license status = %q", status)
	}
	payload.ExpiresAt = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	expired, err := signLicenseForTest(payload, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := verifyLicense(string(expired), "machine-a", publicKey); status != "expired" {
		t.Fatalf("expired license status = %q", status)
	}
}

func importTestLicense(t *testing.T, client *http.Client, baseURL, csrf string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GATEWAY_LICENSE_PUBLIC_KEY", base64.StdEncoding.EncodeToString(publicKey))
	payload := licensePayload{
		SerialNo: "import-1", Corporation: "Example", Product: "AI Gateway",
		LicenseEdition: "enterprise", LicenseVersion: "v1.8.3",
		ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339), MachineCode: licenseMachineCode(),
	}
	license, err := signLicenseForTest(payload, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, _ := writer.CreateFormFile("file", "license.json")
	_, _ = part.Write(license)
	_ = writer.Close()
	request, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/admin/license/import", body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.Header.Set("X-CSRF-Token", csrf)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"edition":"enterprise"`) ||
		!strings.Contains(string(raw), `"status":"valid"`) {
		t.Fatalf("license import = %d %s", response.StatusCode, raw)
	}
	status, current := requestJSON(t, client, http.MethodGet, baseURL+"/api/v1/admin/license", csrf, nil)
	if status != http.StatusOK || current["edition"] != "enterprise" || current["status"] != "valid" {
		t.Fatalf("persisted license = %d %#v", status, current)
	}
}
