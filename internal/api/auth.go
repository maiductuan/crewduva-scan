// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	iterations = 600_000
	sessionTTL = 7 * 24 * time.Hour
	cookieName = "crewduva_session"
)

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return enc.EncodeToString(salt) + "$" + enc.EncodeToString(key), nil
}

func verifyPassword(stored, password string) bool {
	saltText, keyText, ok := strings.Cut(stored, "$")
	salt, err1 := base64.RawStdEncoding.DecodeString(saltText)
	want, err2 := base64.RawStdEncoding.DecodeString(keyText)
	if !ok || err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// Dùng khi email không tồn tại, để thời gian trả lời không lộ tài khoản nào có thật.
var dummyHash, _ = hashPassword("khong-co-tai-khoan-nay")

// limiter đếm trong bộ nhớ; đủ cho một máy chủ, nhiều máy cần kho chung.
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func (l *limiter) allow(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil || len(l.hits) > 10_000 {
		l.hits = map[string][]time.Time{}
	}
	now := time.Now()
	recent := l.hits[key][:0]
	for _, at := range l.hits[key] {
		if now.Sub(at) < window {
			recent = append(recent, at)
		}
	}
	if len(recent) >= max {
		l.hits[key] = recent
		return false
	}
	l.hits[key] = append(recent, now)
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type user struct {
	ID, OrgID  int64
	Email, Org string
	Role       string
}

func (s *Server) startSession(w http.ResponseWriter, ctx context.Context, userID int64) error {
	token := rand.Text()
	sum := sha256.Sum256([]byte(token))
	if _, err := s.Store.DB.Exec(ctx, `INSERT INTO sessions VALUES ($1,$2,$3)`, sum[:], userID, time.Now().Add(sessionTTL)); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.SecureCookie,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	return nil
}

func (s *Server) currentUser(r *http.Request) (*user, error) {
	// Khóa API cho CI: chỉ nộp báo cáo.
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if r.Method != http.MethodPost || r.URL.Path != "/api/import" {
			return nil, nil
		}
		u := user{Role: "member"}
		err := s.Store.DB.QueryRow(r.Context(), `UPDATE api_tokens SET last_used_at=now() WHERE token_hash=$1 RETURNING org_id`, hashToken(token)).Scan(&u.OrgID)
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return &u, err
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(c.Value))
	var u user
	err = s.Store.DB.QueryRow(r.Context(), `SELECT u.id, u.org_id, u.email, o.name, u.role FROM sessions s
		JOIN users u ON u.id=s.user_id JOIN orgs o ON o.id=u.org_id WHERE s.token_hash=$1 AND s.expires_at > now()`, sum[:]).
		Scan(&u.ID, &u.OrgID, &u.Email, &u.Org, &u.Role)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return &u, err
}
