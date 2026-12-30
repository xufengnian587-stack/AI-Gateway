package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xufengnian587-stack/AI-Gateway/internal/persistence"
	"golang.org/x/crypto/bcrypt"
)

const (
	SessionCookieName = "ai_gateway_session"
	CSRFCookieName    = "ai_gateway_csrf"
	LoginCSRFCookie   = "ai_gateway_login_csrf"
)

type User struct {
	ID                 int64
	Username           string
	PasswordHash       string
	Role               string
	UserGroupID        int64
	Note               string
	MustChangePassword bool
	Disabled           bool
	FailedLoginCount   int
	LockedUntil        sql.NullString
	LastLoginAt        sql.NullString
	CreatedAt          string
	UpdatedAt          string
	ExpiresAt          sql.NullString
}

type Session struct {
	ID                int64
	UserID            int64
	CSRFHash          string
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

func RandomToken(bytes int) (string, error) {
	if bytes <= 0 {
		bytes = 32
	}
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func VerifyPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func HashPassword(password string) (string, error) {
	if len(password) < 6 {
		return "", errors.New("password must contain at least 6 characters")
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hashed), err
}

func FindUserByUsername(db persistence.Conn, username string) (*User, error) {
	row := db.QueryRow(`SELECT id, username, password_hash, role, user_group_id, note, must_change_password,
		disabled, failed_login_count, locked_until, last_login_at, created_at, updated_at, expires_at
		FROM users WHERE username = ?`, username)
	return scanUser(row)
}

func FindUserByID(db persistence.Conn, id int64) (*User, error) {
	row := db.QueryRow(`SELECT id, username, password_hash, role, user_group_id, note, must_change_password,
		disabled, failed_login_count, locked_until, last_login_at, created_at, updated_at, expires_at
		FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func scanUser(row interface{ Scan(dest ...any) error }) (*User, error) {
	user := &User{}
	var mustChange, disabled int
	err := row.Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.UserGroupID, &user.Note,
		&mustChange, &disabled, &user.FailedLoginCount, &user.LockedUntil, &user.LastLoginAt,
		&user.CreatedAt, &user.UpdatedAt, &user.ExpiresAt)
	if err != nil {
		return nil, err
	}
	user.MustChangePassword = mustChange != 0
	user.Disabled = disabled != 0
	return user, nil
}

func CreateSession(db persistence.Conn, userID int64, token, csrf string, now time.Time) error {
	_, err := db.Exec(`INSERT INTO sessions
		(token_hash, user_id, csrf_hash, idle_expires_at, absolute_expires_at, last_seen_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		persistence.HashToken(token), userID, persistence.HashToken(csrf),
		now.Add(24*time.Hour).UTC().Format(time.RFC3339Nano),
		now.Add(30*24*time.Hour).UTC().Format(time.RFC3339Nano),
		now.UTC().Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano))
	return err
}

func FindSession(db persistence.Conn, token string, now time.Time) (*Session, error) {
	return FindSessionWithIdleTimeout(db, token, now, 24*time.Hour)
}

func FindSessionWithIdleTimeout(db persistence.Conn, token string, now time.Time, idleTimeout time.Duration) (*Session, error) {
	var session Session
	var idle, absolute string
	err := db.QueryRow(`SELECT id, user_id, csrf_hash, idle_expires_at, absolute_expires_at
		FROM sessions WHERE token_hash = ?`, persistence.HashToken(token)).
		Scan(&session.ID, &session.UserID, &session.CSRFHash, &idle, &absolute)
	if err != nil {
		return nil, err
	}
	session.IdleExpiresAt, _ = time.Parse(time.RFC3339Nano, idle)
	session.AbsoluteExpiresAt, _ = time.Parse(time.RFC3339Nano, absolute)
	if idleTimeout <= 0 {
		idleTimeout = 24 * time.Hour
	}
	var lastSeen string
	_ = db.QueryRow("SELECT last_seen_at FROM sessions WHERE id = ?", session.ID).Scan(&lastSeen)
	lastSeenAt, _ := time.Parse(time.RFC3339Nano, lastSeen)
	if now.Sub(lastSeenAt) > idleTimeout || now.After(session.AbsoluteExpiresAt) {
		_, _ = db.Exec("DELETE FROM sessions WHERE id = ?", session.ID)
		return nil, sql.ErrNoRows
	}
	_, _ = db.Exec("UPDATE sessions SET idle_expires_at = ?, last_seen_at = ? WHERE id = ?",
		now.Add(idleTimeout).UTC().Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano), session.ID)
	return &session, nil
}

func VerifyCSRF(session *Session, token string) bool {
	actual := []byte(persistence.HashToken(token))
	expected := []byte(session.CSRFHash)
	return len(actual) == len(expected) && subtle.ConstantTimeCompare(actual, expected) == 1
}

func DeleteSession(db persistence.Conn, token string) {
	_, _ = db.Exec("DELETE FROM sessions WHERE token_hash = ?", persistence.HashToken(token))
}

func EncodeTOTP(secret string, at time.Time, period, digits int) (string, error) {
	if period <= 0 {
		period = 30
	}
	if digits <= 0 {
		digits = 6
	}
	secret = strings.ToUpper(strings.TrimSpace(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / int64(period))
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	hasher := hmac.New(sha1.New, key)
	_, _ = hasher.Write(msg[:])
	mac := hasher.Sum(nil)
	offset := mac[len(mac)-1] & 0x0f
	value := (uint32(mac[offset]&0x7f) << 24) |
		(uint32(mac[offset+1]) << 16) |
		(uint32(mac[offset+2]) << 8) |
		uint32(mac[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod), nil
}
