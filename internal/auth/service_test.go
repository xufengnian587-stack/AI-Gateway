package auth

import (
	"testing"
	"time"
)

func TestEncodeTOTPMatchesRFC6238(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	got, err := EncodeTOTP(secret, time.Unix(59, 0).UTC(), 30, 6)
	if err != nil {
		t.Fatal(err)
	}
	if got != "287082" {
		t.Fatalf("TOTP = %q, want 287082", got)
	}
}

func TestVaultRoundTrip(t *testing.T) {
	vault := &Vault{key: []byte("0123456789abcdef0123456789abcdef")}
	encrypted, err := vault.EncryptString("secret value")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == "secret value" {
		t.Fatal("value was not encrypted")
	}
	decrypted, err := vault.DecryptString(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted != "secret value" {
		t.Fatalf("decrypted = %q", decrypted)
	}
}
