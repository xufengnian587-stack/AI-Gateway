package httpserver

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const defaultLicensePublicKey = "zxGKjxCoIUjZHvtFhGiiRr5y9DR0gRT3bjrIsOZ/AYE="

type licensePayload struct {
	SerialNo       string `json:"serialNo"`
	Corporation    string `json:"corporation"`
	Product        string `json:"product"`
	LicenseEdition string `json:"licenseEdition"`
	LicenseVersion string `json:"licenseVersion"`
	ExpiresAt      string `json:"expiresAt"`
	MachineCode    string `json:"machineCode,omitempty"`
	Signature      string `json:"signature"`
}

func licenseMachineCode() string {
	hostname, _ := os.Hostname()
	parts := []string{hostname, runtime.GOOS, runtime.GOARCH}
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if raw, err := os.ReadFile(path); err == nil {
			parts = append(parts, strings.TrimSpace(string(raw)))
			break
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (s *Server) licenseStatus(c *gin.Context) {
	machine := licenseMachineCode()
	raw := s.setting("license.current")
	if raw == "" {
		c.JSON(http.StatusOK, gin.H{"edition": "community", "status": "unlicensed", "machineCode": machine, "license": nil})
		return
	}
	status, license := verifyLicense(raw, machine, licensePublicKey())
	edition := "community"
	if status == "valid" {
		edition = "enterprise"
	}
	c.JSON(http.StatusOK, gin.H{"edition": edition, "status": status, "machineCode": machine, "license": license})
}

func (s *Server) currentLicenseEdition() string {
	raw := s.setting("license.current")
	if raw == "" {
		return "community"
	}
	status, _ := verifyLicense(raw, licenseMachineCode(), licensePublicKey())
	if status == "valid" {
		return "enterprise"
	}
	return "community"
}

func (s *Server) importLicense(c *gin.Context) {
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		fail(c, http.StatusBadRequest, "license_file_invalid", "license file is required")
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(raw) == 0 {
		fail(c, http.StatusBadRequest, "license_file_invalid", "license file is invalid")
		return
	}
	if len(raw) > 65536 {
		fail(c, http.StatusRequestEntityTooLarge, "license_file_too_large", "license file exceeds 64 KiB")
		return
	}
	var payload licensePayload
	if json.Unmarshal(raw, &payload) != nil {
		fail(c, http.StatusBadRequest, "license_file_invalid", "license file is not valid JSON")
		return
	}
	if strings.TrimSpace(payload.SerialNo) == "" || strings.TrimSpace(payload.Corporation) == "" ||
		strings.TrimSpace(payload.Product) == "" || strings.TrimSpace(payload.LicenseVersion) == "" ||
		strings.TrimSpace(payload.LicenseEdition) == "" || strings.TrimSpace(payload.Signature) == "" {
		fail(c, http.StatusBadRequest, "license_file_invalid", "license file is missing required fields")
		return
	}
	if _, err := time.Parse(time.RFC3339, payload.ExpiresAt); err != nil {
		fail(c, http.StatusBadRequest, "license_file_invalid", "license expiresAt is invalid")
		return
	}
	status, _ := verifyLicense(string(raw), licenseMachineCode(), licensePublicKey())
	if status != "valid" && status != "expired" {
		fail(c, http.StatusUnprocessableEntity, "license_signature_invalid", "license signature, edition or machine binding is invalid")
		return
	}
	if err := s.setRawSetting("license.current", string(raw)); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not save license")
		return
	}
	s.licenseStatus(c)
}

func licensePublicKey() ed25519.PublicKey {
	value := strings.TrimSpace(os.Getenv("AI_GATEWAY_LICENSE_PUBLIC_KEY"))
	if value == "" {
		value = defaultLicensePublicKey
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		raw, _ = base64.RawStdEncoding.DecodeString(value)
	}
	if len(raw) != ed25519.PublicKeySize {
		raw, _ = hex.DecodeString(value)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(raw)
}

func verifyLicense(raw, machine string, publicKey ed25519.PublicKey) (string, any) {
	var payload licensePayload
	if json.Unmarshal([]byte(raw), &payload) != nil || len(publicKey) != ed25519.PublicKeySize {
		return "invalid", nil
	}
	signature := decodeLicenseSignature(payload.Signature)
	if len(signature) != ed25519.SignatureSize {
		return "invalid", nil
	}
	if strings.ToLower(strings.TrimSpace(payload.LicenseEdition)) != "enterprise" {
		return "invalid", nil
	}
	if payload.MachineCode != "" && !strings.EqualFold(payload.MachineCode, machine) {
		return "invalid", nil
	}
	unsigned := payload
	unsigned.Signature = ""
	canonical, _ := json.Marshal(unsigned)
	if !ed25519.Verify(publicKey, canonical, signature) {
		return "invalid", nil
	}
	expires, err := time.Parse(time.RFC3339, payload.ExpiresAt)
	license := gin.H{"serialNo": payload.SerialNo, "corporation": payload.Corporation, "product": payload.Product,
		"licenseEdition": payload.LicenseEdition, "licenseVersion": payload.LicenseVersion,
		"expiresAt": payload.ExpiresAt}
	if err != nil {
		return "invalid", nil
	}
	if !time.Now().UTC().Before(expires) {
		return "expired", license
	}
	return "valid", license
}

func decodeLicenseSignature(value string) []byte {
	value = strings.TrimSpace(value)
	for _, decoder := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := decoder.DecodeString(value); err == nil {
			return decoded
		}
	}
	decoded, _ := hex.DecodeString(value)
	return decoded
}

func signLicenseForTest(payload licensePayload, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key")
	}
	payload.Signature = ""
	canonical, _ := json.Marshal(payload)
	payload.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	return json.Marshal(payload)
}
