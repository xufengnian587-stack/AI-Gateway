package httpserver

import (
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/auth"
	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
)

func (s *Server) handleLoginCSRF(c *gin.Context) {
	token, err := auth.RandomToken(32)
	if err != nil {
		fail(c, http.StatusInternalServerError, "internal_error", "could not create CSRF token")
		return
	}
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(auth.LoginCSRFCookie, token, 600, "/", "", s.cfg.Security.SecureCookies, false)
	c.Header("X-CSRF-Token", token)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusNoContent)
}

func (s *Server) handleLogin(c *gin.Context) {
	cookieToken, _ := c.Cookie(auth.LoginCSRFCookie)
	headerToken := c.GetHeader("X-CSRF-Token")
	if cookieToken == "" || headerToken == "" || cookieToken != headerToken {
		fail(c, http.StatusForbidden, "csrf_invalid", "invalid CSRF token")
		return
	}
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	user, err := auth.FindUserByUsername(s.store, strings.TrimSpace(payload.Username))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(c, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		}
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not read account")
		return
	}
	if user.Disabled || expired(user.ExpiresAt) {
		fail(c, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if user.LockedUntil.Valid && user.LockedUntil.String != "" {
		if until, parseErr := time.Parse(time.RFC3339Nano, user.LockedUntil.String); parseErr == nil && time.Now().Before(until) {
			fail(c, http.StatusTooManyRequests, "account_locked", "account is temporarily locked")
			return
		}
	}
	if !auth.VerifyPassword(user.PasswordHash, payload.Password) {
		count := user.FailedLoginCount + 1
		now := time.Now().UTC()
		if count >= 5 {
			_, _ = s.store.Exec("UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?",
				count, now.Add(15*time.Minute).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), user.ID)
		} else {
			_, _ = s.store.Exec("UPDATE users SET failed_login_count = ?, updated_at = ? WHERE id = ?",
				count, now.Format(time.RFC3339Nano), user.ID)
		}
		fail(c, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	status, err := s.beginMFAOrLogin(c, user)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not create login session")
		return
	}
	c.SetCookie(auth.LoginCSRFCookie, "", -1, "/", "", s.cfg.Security.SecureCookies, false)
	c.JSON(http.StatusOK, gin.H{"mfa": status})
}

func (s *Server) beginMFAOrLogin(c *gin.Context, user *auth.User) (string, error) {
	var encrypted string
	mfaErr := s.store.QueryRow("SELECT secret_ciphertext FROM user_mfa_totp WHERE user_id = ? ORDER BY id DESC LIMIT 1", user.ID).Scan(&encrypted)
	if mfaErr == nil {
		token, err := s.issueMFAChallenge(c, user.ID, "login", encrypted)
		if err != nil {
			return "", err
		}
		c.Header("X-MFA-Challenge", token)
		return "required", nil
	}
	policy := s.mfaPolicy()
	if policy == "required_all" {
		if _, err := s.issueMFAChallenge(c, user.ID, "setup", ""); err != nil {
			return "", err
		}
		return "setup_required", nil
	}
	if err := s.completeLogin(c, user); err != nil {
		return "", err
	}
	return "authenticated", nil
}

func (s *Server) completeLogin(c *gin.Context, user *auth.User) error {
	now := time.Now().UTC()
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	csrf, err := auth.RandomToken(24)
	if err != nil {
		return err
	}
	if err := auth.CreateSession(s.store, user.ID, token, csrf, now); err != nil {
		return err
	}
	_, _ = s.store.Exec("UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?",
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), user.ID)
	s.setSessionCookies(c, token, csrf, 30*24*60*60)
	return nil
}

func (s *Server) setSessionCookies(c *gin.Context, token, csrf string, maxAge int) {
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(auth.SessionCookieName, token, maxAge, "/", "", s.cfg.Security.SecureCookies, true)
	c.SetCookie(auth.CSRFCookieName, csrf, maxAge, "/", "", s.cfg.Security.SecureCookies, false)
	c.Header("X-CSRF-Token", csrf)
	c.Header("Cache-Control", "no-store")
}

func (s *Server) handleCurrentUser(c *gin.Context, identity *Identity) {
	user := identity.User
	roles := []string{user.Role}
	mfaEnabled := false
	var count int
	if s.store.QueryRow("SELECT COUNT(*) FROM user_mfa_totp WHERE user_id = ?", user.ID).Scan(&count) == nil {
		mfaEnabled = count > 0
	}
	edition := s.currentLicenseEdition()
	identitySources := make([]string, 0)
	sourceRows, _ := s.store.Query(`SELECT DISTINCT s.provider FROM external_identities i
		JOIN enterprise_auth_sources s ON s.id = i.source_id WHERE i.user_id = ?`, user.ID)
	if sourceRows != nil {
		for sourceRows.Next() {
			var provider string
			if sourceRows.Scan(&provider) == nil {
				identitySources = append(identitySources, provider)
			}
		}
		_ = sourceRows.Close()
	}
	c.JSON(http.StatusOK, gin.H{
		"edition":                    edition,
		"hasLocalPassword":           true,
		"id":                         user.ID,
		"identitySources":            identitySources,
		"licenseManagementAvailable": true,
		"licenseViewAvailable":       true,
		"mfaEnabled":                 mfaEnabled,
		"mustChangePassword":         user.MustChangePassword,
		"name":                       user.Username,
		"roles":                      roles,
	})
}

func (s *Server) handleLogout(c *gin.Context, identity *Identity) {
	if identity != nil && identity.Session != nil {
		if token, err := c.Cookie(auth.SessionCookieName); err == nil && token != "" {
			auth.DeleteSession(s.store, token)
		}
	}
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(auth.SessionCookieName, "", -1, "/", "", s.cfg.Security.SecureCookies, true)
	c.SetCookie(auth.CSRFCookieName, "", -1, "/", "", s.cfg.Security.SecureCookies, false)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChangePassword(c *gin.Context, identity *Identity) {
	var payload struct {
		CurrentPassword string `json:"currentpassword"`
		NewPassword     string `json:"newpassword"`
		Password        string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.NewPassword == "" {
		payload.NewPassword = payload.Password
	}
	if !auth.VerifyPassword(identity.User.PasswordHash, payload.CurrentPassword) {
		fail(c, http.StatusBadRequest, "invalid_current_password", "current password is invalid")
		return
	}
	hash, err := auth.HashPassword(payload.NewPassword)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.store.Exec("UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
		hash, now, identity.User.ID); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not update password")
		return
	}
	_, _ = s.store.Exec("DELETE FROM sessions WHERE user_id = ? AND id <> ?", identity.User.ID, identity.Session.ID)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChangeUsername(c *gin.Context, identity *Identity) {
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	payload.Username = strings.TrimSpace(payload.Username)
	if len(payload.Username) < 3 || len(payload.Username) > 64 {
		fail(c, http.StatusBadRequest, "invalid_username", "username must contain 3 to 64 characters")
		return
	}
	if !auth.VerifyPassword(identity.User.PasswordHash, payload.Password) {
		fail(c, http.StatusBadRequest, "invalid_password", "password is invalid")
		return
	}
	_, err := s.store.Exec("UPDATE users SET username = ?, updated_at = ? WHERE id = ?",
		payload.Username, time.Now().UTC().Format(time.RFC3339Nano), identity.User.ID)
	if err != nil {
		fail(c, http.StatusConflict, "username_conflict", "username already exists")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "username": payload.Username})
}

func (s *Server) handleMFAStatus(c *gin.Context, identity *Identity) {
	enabled := false
	var count int
	_ = s.store.QueryRow("SELECT COUNT(*) FROM user_mfa_totp WHERE user_id = ?", identity.User.ID).Scan(&count)
	enabled = count > 0
	c.JSON(http.StatusOK, gin.H{"enabled": enabled, "policy": s.mfaPolicy(), "enterpriseLoginMfa": true})
}

func (s *Server) handleMFASetup(c *gin.Context, identity *Identity) {
	raw := make([]byte, 20)
	_, _ = rand.Read(raw)
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	token, _ := auth.RandomToken(24)
	now := time.Now().UTC()
	_, _ = s.store.Exec("DELETE FROM mfa_transactions WHERE user_id = ? AND kind = 'setup'", identity.User.ID)
	_, err := s.store.Exec(`INSERT INTO mfa_transactions
		(owner, token_hash, user_id, kind, source, secret_ciphertext, failed_attempts, expires_at, created_at)
		VALUES ('browser', ?, ?, 'setup', 'local', ?, 0, ?, ?)`,
		persistence.HashToken(token), identity.User.ID, "plain:"+secret,
		now.Add(10*time.Minute).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not start MFA setup")
		return
	}
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie("ai_gateway_mfa_setup", token, 600, "/", "", s.cfg.Security.SecureCookies, true)
	uri := "otpauth://totp/AI%20Gateway:" + identity.User.Username + "?secret=" + secret + "&issuer=AI%20Gateway"
	c.JSON(http.StatusOK, gin.H{
		"secret":     secret,
		"uri":        uri,
		"otpauthUrl": uri,
	})
}

func (s *Server) handleMFAConfirm(c *gin.Context, identity *Identity) {
	var payload struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}
	_ = bindJSON(c, &payload)
	if payload.Code == "" {
		payload.Code = payload.Token
	}
	token, _ := c.Cookie("ai_gateway_mfa_setup")
	if payload.Token != "" {
		token = payload.Token
	}
	var encrypted string
	err := s.store.QueryRow(`SELECT secret_ciphertext FROM mfa_transactions
		WHERE token_hash = ? AND user_id = ? AND kind = 'setup' AND consumed_at IS NULL AND expires_at > ?`,
		persistence.HashToken(token), identity.User.ID, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&encrypted)
	if err != nil {
		fail(c, http.StatusBadRequest, "mfa_challenge_invalid", "MFA setup is expired or invalid")
		return
	}
	secret, _ := s.vault.DecryptString(encrypted)
	valid := false
	now := time.Now().UTC()
	for _, delta := range []int{-1, 0, 1} {
		expected, _ := auth.EncodeTOTP(secret, now.Add(time.Duration(delta*30)*time.Second), 30, 6)
		if expected == strings.TrimSpace(payload.Code) {
			valid = true
			break
		}
	}
	if !valid {
		fail(c, http.StatusBadRequest, "mfa_code_invalid", "invalid MFA code")
		return
	}
	_, _ = s.store.Exec("DELETE FROM user_mfa_totp WHERE user_id = ?", identity.User.ID)
	_, err = s.store.Exec(`INSERT INTO user_mfa_totp(user_id, secret_ciphertext, last_counter, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`, identity.User.ID, encrypted, now.Unix()/30,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not enable MFA")
		return
	}
	_, _ = s.store.Exec("UPDATE mfa_transactions SET consumed_at = ? WHERE token_hash = ?", now.Format(time.RFC3339Nano), persistence.HashToken(token))
	c.JSON(http.StatusOK, gin.H{"mfa": "authenticated", "enabled": true, "recoveryCodes": []string{}})
}

func (s *Server) handleMFADelete(c *gin.Context, identity *Identity) {
	_, _ = s.store.Exec("DELETE FROM user_mfa_totp WHERE user_id = ?", identity.User.ID)
	c.JSON(http.StatusOK, gin.H{"enabled": false})
}

const mfaChallengeCookie = "ai_gateway_mfa_challenge"

func (s *Server) mfaPolicy() string {
	var raw string
	_ = s.store.QueryRow("SELECT value FROM settings WHERE key = 'identity.mfa_settings'").Scan(&raw)
	var settings struct {
		Policy string `json:"policy"`
	}
	_ = json.Unmarshal([]byte(raw), &settings)
	if settings.Policy == "required_all" {
		return "required_all"
	}
	return "optional"
}

func (s *Server) issueMFAChallenge(c *gin.Context, userID int64, kind, encryptedSecret string) (string, error) {
	if encryptedSecret == "" {
		raw := make([]byte, 20)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		var err error
		encryptedSecret, err = s.vault.EncryptString(secret)
		if err != nil {
			return "", err
		}
	}
	token, err := auth.RandomToken(24)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	_, _ = s.store.Exec("DELETE FROM mfa_transactions WHERE user_id = ? AND kind = ? AND consumed_at IS NULL", userID, kind)
	_, err = s.store.Exec(`INSERT INTO mfa_transactions
		(owner, token_hash, user_id, kind, source, secret_ciphertext, failed_attempts, expires_at, created_at)
		VALUES ('browser', ?, ?, ?, 'local', ?, 0, ?, ?)`,
		persistence.HashToken(token), userID, kind, encryptedSecret,
		now.Add(10*time.Minute).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return "", err
	}
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(mfaChallengeCookie, token, 600, "/api/v1/auth/mfa", "", s.cfg.Security.SecureCookies, true)
	return token, nil
}

func (s *Server) challengeTransaction(c *gin.Context, kind string) (int64, string, int64, error) {
	token, _ := c.Cookie(mfaChallengeCookie)
	if token == "" {
		token = c.GetHeader("X-MFA-Challenge")
	}
	if token == "" {
		return 0, "", 0, sql.ErrNoRows
	}
	var transactionID, userID int64
	var encrypted string
	err := s.store.QueryRow(`SELECT id, user_id, secret_ciphertext FROM mfa_transactions
		WHERE token_hash = ? AND kind = ? AND consumed_at IS NULL AND expires_at > ?`,
		persistence.HashToken(token), kind, time.Now().UTC().Format(time.RFC3339Nano)).
		Scan(&transactionID, &userID, &encrypted)
	return transactionID, encrypted, userID, err
}

func (s *Server) verifyMFACode(encrypted, code string) bool {
	secret, err := s.vault.DecryptString(encrypted)
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	for _, delta := range []int{-1, 0, 1} {
		expected, _ := auth.EncodeTOTP(secret, now.Add(time.Duration(delta*30)*time.Second), 30, 6)
		if expected == strings.TrimSpace(code) {
			return true
		}
	}
	return false
}

func (s *Server) handleMFAChallengeSetup(c *gin.Context) {
	_, encrypted, _, err := s.challengeTransaction(c, "setup")
	if err != nil {
		fail(c, http.StatusBadRequest, "mfa_challenge_invalid", "MFA setup challenge is expired or invalid")
		return
	}
	secret, err := s.vault.DecryptString(encrypted)
	if err != nil {
		fail(c, http.StatusInternalServerError, "material_decryption_failed", "could not decrypt MFA setup")
		return
	}
	var username string
	_ = s.store.QueryRow(`SELECT u.username FROM users u JOIN mfa_transactions t ON t.user_id = u.id
		WHERE t.secret_ciphertext = ? LIMIT 1`, encrypted).Scan(&username)
	uri := "otpauth://totp/AI%20Gateway:" + username + "?secret=" + secret + "&issuer=AI%20Gateway"
	c.JSON(http.StatusOK, gin.H{"secret": secret, "uri": uri})
}

func (s *Server) handleMFAChallengeVerify(c *gin.Context) {
	var payload struct {
		Code string `json:"code"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	transactionID, encrypted, userID, err := s.challengeTransaction(c, "login")
	if err != nil {
		fail(c, http.StatusBadRequest, "mfa_challenge_invalid", "MFA challenge is expired or invalid")
		return
	}
	if !s.verifyMFACode(encrypted, payload.Code) {
		fail(c, http.StatusBadRequest, "mfa_code_invalid", "invalid MFA code")
		return
	}
	user, err := auth.FindUserByID(s.store, userID)
	if err != nil || user.Disabled {
		fail(c, http.StatusUnauthorized, "authentication_required", "account is unavailable")
		return
	}
	_, _ = s.store.Exec("UPDATE mfa_transactions SET consumed_at = ? WHERE id = ?", nowRFC3339(), transactionID)
	if err := s.completeLogin(c, user); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not create session")
		return
	}
	c.SetCookie(mfaChallengeCookie, "", -1, "/api/v1/auth/mfa", "", s.cfg.Security.SecureCookies, true)
	c.JSON(http.StatusOK, gin.H{"mfa": "authenticated"})
}

func (s *Server) handleMFAChallengeSetupConfirm(c *gin.Context) {
	var payload struct {
		Code string `json:"code"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	transactionID, encrypted, userID, err := s.challengeTransaction(c, "setup")
	if err != nil {
		fail(c, http.StatusBadRequest, "mfa_challenge_invalid", "MFA setup challenge is expired or invalid")
		return
	}
	if !s.verifyMFACode(encrypted, payload.Code) {
		fail(c, http.StatusBadRequest, "mfa_code_invalid", "invalid MFA code")
		return
	}
	now := time.Now().UTC()
	_, _ = s.store.Exec("DELETE FROM user_mfa_totp WHERE user_id = ?", userID)
	if _, err := s.store.Exec(`INSERT INTO user_mfa_totp(user_id, secret_ciphertext, last_counter, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`, userID, encrypted, now.Unix()/30,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not enable MFA")
		return
	}
	_, _ = s.store.Exec("UPDATE mfa_transactions SET consumed_at = ? WHERE id = ?", now.Format(time.RFC3339Nano), transactionID)
	user, err := auth.FindUserByID(s.store, userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not read account")
		return
	}
	if err := s.completeLogin(c, user); err != nil {
		fail(c, http.StatusInternalServerError, "database_unavailable", "could not create session")
		return
	}
	c.SetCookie(mfaChallengeCookie, "", -1, "/api/v1/auth/mfa", "", s.cfg.Security.SecureCookies, true)
	c.JSON(http.StatusOK, gin.H{"mfa": "authenticated"})
}
