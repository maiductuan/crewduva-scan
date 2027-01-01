// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/mail"
	"os"
	"slices"
	"strings"
	"time"
)

var roles = []string{"admin", "member", "viewer"}

func validEmail(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email && len(email) <= 200
}

func validPassword(p string) bool { return len(p) >= 12 && len(p) <= 200 }

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Bootstrap tạo quản trị viên đầu tiên khi database còn trống.
func (s *Server) Bootstrap(ctx context.Context, email, password string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var n int
	if err := s.Store.DB.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil || n > 0 {
		return false, err
	}
	if !validEmail(email) || !validPassword(password) {
		return false, bad("CREWDUVA_ADMIN_EMAIL hoặc CREWDUVA_ADMIN_PASSWORD không hợp lệ (mật khẩu từ 12 ký tự)")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return false, err
	}
	_, err = s.Store.DB.Exec(ctx, `WITH o AS (INSERT INTO orgs (name) VALUES ('Mặc định') RETURNING id)
		INSERT INTO users (org_id,email,password_hash,role) SELECT id,$1,$2,'admin' FROM o`, email, hash)
	return err == nil, err
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct{ Current, Next string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !s.limit.allow("pw:"+u.Email, 8, 15*time.Minute) {
		return nil, httpError{http.StatusTooManyRequests, "thử quá nhiều lần, chờ 15 phút"}
	}
	var hash string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, u.ID).Scan(&hash); err != nil {
		return nil, err
	}
	if !verifyPassword(hash, in.Current) {
		return nil, bad("mật khẩu hiện tại không đúng")
	}
	if !validPassword(in.Next) {
		return nil, bad("mật khẩu mới từ 12 ký tự")
	}
	next, err := hashPassword(in.Next)
	if err != nil {
		return nil, err
	}
	if _, err := s.Store.DB.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1`, u.ID, next); err != nil {
		return nil, err
	}
	// Đổi mật khẩu thì mọi phiên cũ mất hiệu lực.
	if _, err := s.Store.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, u.ID); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, s.startSession(w, r.Context(), u.ID)
}

func (s *Server) listMembers(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	return s.Store.Rows(r.Context(), `SELECT id, email, role, created_at FROM users WHERE org_id=$1 ORDER BY id`, u.OrgID)
}

// Chưa có gửi email: quản trị viên nhận mật khẩu tạm một lần và tự chuyển cho người đó.
func (s *Server) addMember(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct{ Email, Role string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if !validEmail(in.Email) || !slices.Contains(roles, in.Role) {
		return nil, bad("email hoặc vai trò không hợp lệ")
	}
	password := rand.Text()
	hash, err := hashPassword(password)
	if err != nil {
		return nil, err
	}
	if _, err := s.Store.DB.Exec(r.Context(), `INSERT INTO users (org_id,email,password_hash,role) VALUES ($1,$2,$3,$4)`, u.OrgID, in.Email, hash, in.Role); err != nil {
		return nil, err
	}
	return map[string]string{"password": password}, nil
}

func (s *Server) removeMember(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	if id == u.ID {
		return nil, bad("không tự xóa chính mình")
	}
	tag, err := s.Store.DB.Exec(r.Context(), `DELETE FROM users WHERE id=$1 AND org_id=$2`, id, u.OrgID)
	if err == nil && tag.RowsAffected() == 0 {
		return nil, httpError{http.StatusNotFound, "không tìm thấy"}
	}
	return map[string]bool{"ok": true}, err
}

func (s *Server) listTokens(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	return s.Store.Rows(r.Context(), `SELECT id, name, created_at, last_used_at FROM api_tokens WHERE org_id=$1 ORDER BY id DESC`, u.OrgID)
}

// Khóa API chỉ dùng để nộp báo cáo từ CI; giá trị chỉ hiện một lần.
func (s *Server) createToken(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct{ Name string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !nameRe.MatchString(in.Name) {
		return nil, bad("tên không hợp lệ")
	}
	token := "crewduva_" + rand.Text()
	if _, err := s.Store.DB.Exec(r.Context(), `INSERT INTO api_tokens (org_id,name,token_hash) VALUES ($1,$2,$3)`, u.OrgID, in.Name, hashToken(token)); err != nil {
		return nil, err
	}
	return map[string]string{"token": token}, nil
}

func (s *Server) deleteToken(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	_, err = s.Store.DB.Exec(r.Context(), `DELETE FROM api_tokens WHERE id=$1 AND org_id=$2`, id, u.OrgID)
	return map[string]bool{"ok": true}, err
}

func (s *Server) deleteTarget(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var running int
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM tasks WHERE org_id=$1 AND target_id=$2 AND status='running'`, u.OrgID, id).Scan(&running); err != nil {
		return nil, err
	}
	if running > 0 {
		return nil, conflict("đang quét tài sản này; hủy lượt quét trước")
	}
	var kind, value string
	if err := s.Store.DB.QueryRow(r.Context(), `DELETE FROM targets WHERE id=$1 AND org_id=$2 RETURNING kind, value`, id, u.OrgID).Scan(&kind, &value); err != nil {
		return nil, err
	}
	if kind == "source" && value != "" {
		_ = os.RemoveAll(value)
	}
	return map[string]bool{"ok": true}, nil
}
