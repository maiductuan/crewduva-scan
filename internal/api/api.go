// SPDX-License-Identifier: AGPL-3.0-only

// Package api là HTTP API cho bảng điều khiển.
package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/maiductuan/crewduva-scan/internal/i18n"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/secret"
	"github.com/maiductuan/crewduva-scan/internal/store"
)

type Server struct {
	Store        *store.Store
	Plugins      map[string]*plugin.Plugin
	Targets      Targets
	SecureCookie bool
	AllowSignup  bool
	Secrets      *secret.Box
	Fetch        repo.Fetcher // hỏi máy chủ git về pull request
	limit        limiter
	uploads      atomic.Int32 // mỗi lượt tải lên giữ tới 100 MB trong RAM
}

type httpError struct {
	status  int
	message string
}

func (e httpError) Error() string { return e.message }

func bad(message string) error      { return httpError{http.StatusBadRequest, message} }
func conflict(message string) error { return httpError{http.StatusConflict, message} }

type handler func(w http.ResponseWriter, r *http.Request, u *user) (any, error)

func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return bad("dữ liệu gửi lên không hợp lệ")
	}
	return nil
}

// route: public=true thì không cần đăng nhập; còn lại luôn có u khác nil.
func (s *Server) route(mux *http.ServeMux, pattern string, public bool, maxBody int64, h handler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		out, err := func() (any, error) {
			// Webhook không dùng cookie mà tự chứng minh bằng khóa, và bên gọi không thêm được header.
			signed := strings.HasPrefix(pattern, "POST /api/hooks/")
			// Header tùy chỉnh buộc trình duyệt hỏi CORS, nên trang khác không gửi được.
			if r.Method != http.MethodGet && r.Header.Get("X-Crewduva") != "1" && !signed {
				return nil, httpError{http.StatusForbidden, "thiếu header X-Crewduva"}
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			var u *user
			if !public {
				var err error
				if u, err = s.currentUser(r); err != nil {
					return nil, err
				}
				if u == nil {
					return nil, httpError{http.StatusUnauthorized, "cần đăng nhập"}
				}
			}
			// Người chỉ xem: không đổi được gì ngoài mật khẩu và phiên của mình.
			if u != nil && u.Role == "viewer" && r.Method != http.MethodGet && r.URL.Path != "/api/logout" && r.URL.Path != "/api/password" {
				return nil, httpError{http.StatusForbidden, "tài khoản chỉ được xem"}
			}
			return h(w, r, u)
		}()
		var known httpError
		var pg *pgconn.PgError
		switch {
		case err == nil:
		case errors.As(err, &known):
		case errors.Is(err, store.ErrNotFound) || errors.Is(err, pgx.ErrNoRows):
			known = httpError{http.StatusNotFound, "không tìm thấy"}
		case errors.As(err, &pg) && pg.Code == "23505":
			known = httpError{http.StatusConflict, "đã tồn tại"}
		default:
			slog.Error("api", "path", r.URL.Path, "err", err)
			known = httpError{http.StatusInternalServerError, "lỗi máy chủ"}
		}
		if err != nil {
			w.WriteHeader(known.status)
			out = map[string]string{"error": known.message}
		}
		if i18n.Lang(r) == "en" {
			translate(out)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

// translate dịch các trường mang thông báo của máy chủ; dữ liệu của người dùng giữ nguyên.
func translate(out any) {
	switch v := out.(type) {
	case map[string]string:
		for _, key := range []string{"error", "ignored"} {
			if v[key] != "" {
				v[key] = i18n.English(v[key])
			}
		}
	case map[string]any:
		for _, key := range []string{"error", "ignored"} {
			if s, ok := v[key].(string); ok {
				v[key] = i18n.English(s)
			}
		}
	case []map[string]any:
		for _, row := range v {
			translate(row)
		}
	}
}

type credentials struct {
	Org      string `json:"org"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request, _ *user) (any, error) {
	if !s.AllowSignup {
		return nil, httpError{http.StatusForbidden, "đang tắt đăng ký"}
	}
	var in credentials
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Org, in.Email = strings.TrimSpace(in.Org), strings.ToLower(strings.TrimSpace(in.Email))
	if a, err := mail.ParseAddress(in.Email); err != nil || a.Address != in.Email || len(in.Email) > 200 {
		return nil, bad("email không hợp lệ")
	}
	if in.Org == "" || len(in.Org) > 100 || len(in.Password) < 12 || len(in.Password) > 200 {
		return nil, bad("cần tên tổ chức và mật khẩu từ 12 ký tự")
	}
	if !s.limit.allow("reg:"+clientIP(r), 10, time.Hour) {
		return nil, httpError{http.StatusTooManyRequests, "thử lại sau"}
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	var userID int64
	err = s.Store.DB.QueryRow(r.Context(), `WITH o AS (INSERT INTO orgs (name) VALUES ($1) RETURNING id)
		INSERT INTO users (org_id,email,password_hash) SELECT id,$2,$3 FROM o RETURNING id`, in.Org, in.Email, hash).Scan(&userID)
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, s.startSession(w, r.Context(), userID)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, _ *user) (any, error) {
	var in credentials
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if !s.limit.allow("ip:"+clientIP(r), 100, 15*time.Minute) || !s.limit.allow("login:"+clientIP(r)+":"+email, 8, 15*time.Minute) {
		return nil, httpError{http.StatusTooManyRequests, "thử quá nhiều lần, chờ 15 phút"}
	}
	var id int64
	hash := dummyHash
	err := s.Store.DB.QueryRow(r.Context(), `SELECT id, password_hash FROM users WHERE email=$1`, email).Scan(&id, &hash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !verifyPassword(hash, in.Password) || id == 0 {
		return nil, httpError{http.StatusUnauthorized, "email hoặc mật khẩu không đúng"}
	}
	return map[string]bool{"ok": true}, s.startSession(w, r.Context(), id)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, u *user) (any, error) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true})
	_, err := s.Store.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, u.ID)
	return map[string]bool{"ok": true}, err
}

func (s *Server) me(_ http.ResponseWriter, _ *http.Request, u *user) (any, error) {
	return map[string]string{"email": u.Email, "org": u.Org, "role": u.Role}, nil
}

// Handler trả về toàn bộ API dưới /api/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	const small = 64 << 10
	s.route(mux, "POST /api/register", true, small, s.register)
	s.route(mux, "POST /api/login", true, small, s.login)
	s.route(mux, "POST /api/logout", false, small, s.logout)
	s.route(mux, "GET /api/me", false, small, s.me)
	s.route(mux, "GET /api/plugins", false, small, s.listPlugins)
	s.route(mux, "GET /api/overview", false, small, s.overview)
	s.route(mux, "GET /api/targets", false, small, s.listTargets)
	s.route(mux, "POST /api/targets", false, small, s.createTarget)
	s.route(mux, "POST /api/targets/source", false, maxUpload+small, s.uploadSource)
	s.route(mux, "POST /api/targets/{id}/verify", false, small, s.verifyTarget)
	s.route(mux, "GET /api/ignores", false, small, s.listIgnores)
	s.route(mux, "POST /api/ignores", false, small, s.createIgnore)
	s.route(mux, "DELETE /api/ignores/{id}", false, small, s.deleteIgnore)
	s.route(mux, "GET /api/tasks", false, small, s.listTasks)
	s.route(mux, "POST /api/tasks", false, small, s.createTask)
	s.route(mux, "POST /api/tasks/{id}/cancel", false, small, s.cancelTask)
	s.route(mux, "POST /api/import", false, 16<<20, s.importReport)
	s.route(mux, "GET /api/findings", false, small, s.listFindings)
	s.route(mux, "GET /api/findings/summary", false, small, s.summarizeFindings)
	s.route(mux, "GET /api/findings/groups", false, small, s.groupFindings)
	s.route(mux, "POST /api/findings/status", false, small, s.setStatuses)
	s.route(mux, "POST /api/findings/{id}/status", false, small, s.setStatus)
	s.route(mux, "DELETE /api/targets/{id}", false, small, adminOnly(s.deleteTarget))
	s.route(mux, "POST /api/password", false, small, s.changePassword)
	s.route(mux, "GET /api/members", false, small, adminOnly(s.listMembers))
	s.route(mux, "POST /api/members", false, small, adminOnly(s.addMember))
	s.route(mux, "DELETE /api/members/{id}", false, small, adminOnly(s.removeMember))
	s.route(mux, "GET /api/tokens", false, small, adminOnly(s.listTokens))
	s.route(mux, "POST /api/tokens", false, small, adminOnly(s.createToken))
	s.route(mux, "DELETE /api/tokens/{id}", false, small, adminOnly(s.deleteToken))
	s.route(mux, "PUT /api/targets/{id}/config", false, small, s.saveScanConfig)
	s.route(mux, "POST /api/targets/{id}/scan", false, small, s.scanNow)
	s.route(mux, "POST /api/targets/{id}/hook", false, small, adminOnly(s.createHook))
	s.route(mux, "DELETE /api/targets/{id}/hook", false, small, adminOnly(s.deleteHook))
	s.route(mux, "POST /api/hooks/{id}", true, maxHookBody, s.runHook)
	s.route(mux, "GET /api/hooks/{id}/pulls/{pr}", true, small, s.pullResult)
	s.route(mux, "GET /api/targets/{id}/pulls", false, small, s.listPulls)
	s.route(mux, "POST /api/targets/{id}/pulls", false, small, s.scanPull)
	s.route(mux, "GET /api/targets/{id}/pulls/{pr}", false, small, s.pullFindings)
	return mux
}

func adminOnly(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, u *user) (any, error) {
		if u.Role != "admin" {
			return nil, httpError{http.StatusForbidden, "cần quyền quản trị"}
		}
		return h(w, r, u)
	}
}
