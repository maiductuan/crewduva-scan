// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/store"
)

// Gói push của GitHub liệt kê từng commit nên có thể lớn.
const maxHookBody = 10 << 20

func hookContext(id int64) string { return "hook:" + strconv.FormatInt(id, 10) }

type push struct {
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Deleted bool   `json:"deleted"`
	// GitHub đặt nhánh mặc định ở repository, GitLab ở project.
	Repository struct {
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
	Project struct {
		DefaultBranch string `json:"default_branch"`
	} `json:"project"`
}

// ignored nói vì sao lần push không cần quét; chuỗi rỗng là cần quét.
// Kho git chỉ quét đúng nhánh đã cấu hình, nên push nhánh khác quét lại cũng ra mã cũ.
func (p push) ignored(kind, ref string) string {
	if p.Deleted || (p.After != "" && strings.Trim(p.After, "0") == "") {
		return "xóa nhánh hoặc thẻ"
	}
	if kind != "git" {
		return ""
	}
	if ref == "" {
		ref = p.Repository.DefaultBranch + p.Project.DefaultBranch
		if ref == "" {
			return ""
		}
	}
	if p.Ref != "refs/heads/"+ref && p.Ref != "refs/tags/"+ref {
		return "không phải nhánh đang theo dõi (" + ref + ")"
	}
	return ""
}

// pullEvent gộp hai dạng: pull_request của GitHub và Merge Request Hook của GitLab.
type pullEvent struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Title string `json:"title"`
		Head  struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
	Attributes struct {
		IID          int    `json:"iid"`
		Action       string `json:"action"`
		OldRev       string `json:"oldrev"`
		Title        string `json:"title"`
		TargetBranch string `json:"target_branch"`
		LastCommit   struct {
			ID string `json:"id"`
		} `json:"last_commit"`
	} `json:"object_attributes"`
}

func (e pullEvent) pull(kind, ref string) (store.Pull, string) {
	p := store.Pull{Number: e.Number, SHA: e.PullRequest.Head.SHA, Title: e.PullRequest.Title}
	base := e.PullRequest.Base.Ref
	changed := slices.Contains([]string{"opened", "synchronize", "reopened", "ready_for_review"}, e.Action)
	if a := e.Attributes; a.IID > 0 {
		p, base = store.Pull{Number: a.IID, SHA: a.LastCommit.ID, Title: a.Title}, a.TargetBranch
		// "update" không kèm oldrev là sửa tiêu đề, gắn nhãn: mã không đổi.
		changed = a.Action == "open" || a.Action == "reopen" || (a.Action == "update" && a.OldRev != "")
	}
	p.Base = base
	switch {
	case kind != "git":
		return p, "chỉ tài sản kho git quét được pull request"
	case !changed:
		return p, "mã không đổi"
	// Tài sản không chỉ định nhánh thì nhận mọi nhánh đích.
	case ref != "" && base != ref:
		return p, "không nhắm vào nhánh đang theo dõi (" + ref + ")"
	}
	return p, ""
}

// bearerTarget kiểm khóa trigger gửi trong header Authorization.
func (s *Server) bearerTarget(r *http.Request, id int64) (orgID int64, ok bool) {
	key, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	err := s.Store.DB.QueryRow(r.Context(), `SELECT org_id FROM targets WHERE id=$1 AND hook_hash=$2`, id, hashToken(key)).Scan(&orgID)
	return orgID, err == nil
}

// runHook nhận ba cách gọi, cùng một khóa: lệnh trong CI (Authorization: Bearer),
// webhook GitHub (chữ ký HMAC của nội dung) và webhook GitLab (X-Gitlab-Token).
func (s *Server) runHook(_ http.ResponseWriter, r *http.Request, _ *user) (any, error) {
	if !s.limit.allow("hook:"+clientIP(r), 60, time.Minute) {
		return nil, httpError{http.StatusTooManyRequests, "gọi quá nhiều, thử lại sau"}
	}
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	// Sai tài sản hay sai khóa trả lời như nhau.
	denied := httpError{http.StatusUnauthorized, "khóa trigger không đúng"}
	var orgID int64
	var enabled bool
	var kind, ref string
	var hash, sealed []byte
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT org_id, enabled, kind, ref, hook_hash, hook_secret FROM targets
		WHERE id=$1 AND hook_hash IS NOT NULL`, id).Scan(&orgID, &enabled, &kind, &ref, &hash, &sealed); err != nil {
		return nil, denied
	}
	matches := func(key string) bool { return subtle.ConstantTimeCompare(hashToken(key), hash) == 1 }

	event, body := "", []byte(nil)
	switch {
	case r.Header.Get("X-GitHub-Event") != "":
		event = r.Header.Get("X-GitHub-Event")
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, bad("nội dung quá lớn hoặc tải dở")
		}
		key, err := s.Secrets.Open(sealed, hookContext(id))
		if err != nil {
			return nil, denied
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(body)
		if !hmac.Equal([]byte("sha256="+hex.EncodeToString(mac.Sum(nil))), []byte(r.Header.Get("X-Hub-Signature-256"))) {
			return nil, denied
		}
		if event == "ping" {
			return map[string]bool{"ok": true}, nil
		}
		// GitHub mặc định gửi dạng form, JSON nằm trong trường payload.
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			form, err := url.ParseQuery(string(body))
			if err != nil {
				return nil, bad("nội dung webhook không đọc được")
			}
			body = []byte(form.Get("payload"))
		}
	case r.Header.Get("X-Gitlab-Event") != "":
		if !matches(r.Header.Get("X-Gitlab-Token")) {
			return nil, denied
		}
		switch r.Header.Get("X-Gitlab-Event") {
		case "Push Hook", "Tag Push Hook":
			event = "push"
		case "Merge Request Hook":
			event = "pull_request"
		}
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, bad("nội dung quá lớn hoặc tải dở")
		}
	case r.URL.Query().Get("pr") != "":
		if _, ok := s.bearerTarget(r, id); !ok {
			return nil, denied
		}
		number, _ := strconv.Atoi(r.URL.Query().Get("pr"))
		if !enabled {
			return nil, conflict("tự động quét của tài sản này đang tắt")
		}
		return s.queuePull(r.Context(), orgID, id, store.Pull{Number: number, SHA: r.URL.Query().Get("sha")})
	default:
		if _, ok := s.bearerTarget(r, id); !ok {
			return nil, denied
		}
	}

	if body != nil {
		if event == "pull_request" {
			var p pullEvent
			if err := json.Unmarshal(body, &p); err != nil {
				return nil, bad("nội dung webhook không đọc được")
			}
			pull, why := p.pull(kind, ref)
			if why != "" {
				return map[string]string{"ignored": why}, nil
			}
			if !enabled {
				return nil, conflict("tự động quét của tài sản này đang tắt")
			}
			return s.queuePull(r.Context(), orgID, id, pull)
		}
		if event != "push" {
			return map[string]string{"ignored": "chỉ quét khi có push hoặc pull request"}, nil
		}
		var p push
		if err := json.Unmarshal(body, &p); err != nil || p.Ref == "" {
			return nil, bad("nội dung webhook không đọc được")
		}
		if why := p.ignored(kind, ref); why != "" {
			return map[string]string{"ignored": why}, nil
		}
	}
	if !enabled {
		return nil, conflict("tự động quét của tài sản này đang tắt")
	}
	return s.queue(r.Context(), orgID, id)
}
