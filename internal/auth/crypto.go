package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xufengnian587-stack/AI-Gateway/internal/config"
)

type Vault struct {
	key []byte
}

func OpenVault(cfg config.Config) (*Vault, error) {
	var key []byte
	if active := strings.TrimSpace(cfg.Security.ActiveCredentialKeyID); active != "" {
		if encoded := strings.TrimSpace(cfg.Security.CredentialKeys[active]); encoded != "" {
			decoded, err := decodeKey(encoded)
			if err != nil {
				return nil, fmt.Errorf("decode credential key %q: %w", active, err)
			}
			key = decoded
		}
	}
	path := cfg.Security.CredentialKeyPath
	if len(key) == 0 && path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			decoded, decodeErr := decodeKey(strings.TrimSpace(string(raw)))
			if decodeErr == nil {
				key = decoded
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read credential key: %w", err)
		} else {
			generated := make([]byte, 32)
			if _, err := rand.Read(generated); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(path, []byte(base64.RawURLEncoding.EncodeToString(generated)), 0o600); err != nil {
				return nil, err
			}
			key = generated
		}
	}
	if len(key) == 0 {
		derived := sha256.Sum256([]byte("ai-gateway-local-development-key"))
		key = derived[:]
	}
	return &Vault{key: append([]byte(nil), key...)}, nil
}

func decodeKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, decoder := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding} {
		if decoded, err := decoder.DecodeString(value); err == nil && len(decoded) >= 16 {
			return decoded[:32], nil
		}
	}
	if decoded, err := hex.DecodeString(value); err == nil && len(decoded) >= 16 {
		return decoded[:32], nil
	}
	if len(value) >= 16 {
		sum := sha256.Sum256([]byte(value))
		return sum[:], nil
	}
	return nil, errors.New("credential key is too short")
}

func (v *Vault) Encrypt(plain []byte) (string, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plain, nil)
	return "v1." + base64.RawURLEncoding.EncodeToString(nonce) + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (v *Vault) Decrypt(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "plain:") {
		return []byte(strings.TrimPrefix(value, "plain:")), nil
	}
	parts := strings.Split(value, ".")
	if len(parts) == 2 && parts[0] == "v1" {
		return base64.RawURLEncoding.DecodeString(parts[1])
	}
	if len(parts) != 3 || parts[0] != "v1" {
		return []byte(value), nil
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, sealed, nil)
}

func (v *Vault) EncryptString(value string) (string, error) {
	return v.Encrypt([]byte(value))
}

func (v *Vault) DecryptString(value string) (string, error) {
	raw, err := v.Decrypt(value)
	return string(raw), err
}
