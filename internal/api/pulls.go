// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/store"
)

var shaRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

const maxPR = 1<<31 - 1

// queuePull xếp cấu hình quét của tài sản cho một commit của pull request.
func (s *Server) queuePull(ctx context.Context, orgID, targetID int64, p store.Pull) (any, error) {
	if p.Number < 1 || p.Number > maxPR || !shaRe.MatchString(p.SHA) {
		return nil, bad("cần số pull request và mã commit")
	}
	var kind string
	var plugins []string
	var queued int
	if err := s.Store.DB.QueryRow(ctx, `SELECT kind, plugins, (SELECT count(*) FROM tasks WHERE org_id=$2 AND status IN ('queued','running'))
		FROM targets WHERE id=$1 AND org_id=$2`, targetID, orgID).Scan(&kind, &plugins, &queued); err != nil {
		return nil, err
	}
	if kind != "git" {
		return nil, bad("chỉ tài sản kho git quét được pull request")
	}
	if len(plugins) == 0 {
		return nil, bad("tài sản chưa chọn công cụ quét")
	}
	if queued+len(plugins) > maxQueued {
		return nil, httpError{http.StatusTooManyRequests, "đang có quá nhiều tác vụ chờ"}
	}
	if len(p.Base) > 200 {
		return nil, bad("tên nhánh quá dài")
	}
	n, err := s.Store.EnqueuePull(ctx, orgID, targetID, p, plugins)
	return map[string]int64{"queued": n}, err
}

// scanPull: người dùng nhập số pull request, Crewduva Scan tự hỏi máy chủ git commit mới nhất.
func (s *Server) scanPull(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		PR int `json:"pr"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.PR < 1 || in.PR > maxPR {
		return nil, bad("số pull request không hợp lệ")
	}
	if !s.limit.allow("pull:"+strconv.FormatInt(u.OrgID, 10), 30, time.Minute) {
		return nil, httpError{http.StatusTooManyRequests, "gọi quá nhiều, thử lại sau"}
	}
	var source repo.Source
	var sealed []byte
	var kind string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT kind, value, provider, secret FROM targets WHERE id=$1 AND org_id=$2`, id, u.OrgID).
		Scan(&kind, &source.URL, &source.Provider, &sealed); err != nil {
		return nil, err
	}
	if kind != "git" {
		return nil, bad("chỉ tài sản kho git quét được pull request")
	}
	if len(sealed) > 0 {
		if source.Token, err = s.Secrets.Open(sealed, source.URL); err != nil {
			return nil, bad("không giải mã được khóa đọc kho")
		}
	}
	info, err := s.Fetch.Pull(r.Context(), source, in.PR)
	if err != nil {
		return nil, bad(err.Error())
	}
	return s.queuePull(r.Context(), u.OrgID, id, store.Pull{Number: in.PR, SHA: info.SHA, Title: info.Title, Base: info.Base})
}

func (s *Server) listPulls(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.Store.Rows(r.Context(), `SELECT x.pr, x.sha, x.title, x.base, x.updated_at, c.*,
			(SELECT count(*) FROM tasks t WHERE t.target_id=x.target_id AND t.sha=x.sha AND t.pr=x.pr AND t.status IN ('queued','running')) AS active,
			-- Chỉ tính lần chạy mới nhất của mỗi công cụ.
			(SELECT count(*) FROM (SELECT DISTINCT ON (t.plugin) t.status, t.error FROM tasks t
					WHERE t.target_id=x.target_id AND t.pr=x.pr AND t.sha=x.sha ORDER BY t.plugin, t.id DESC) l
				WHERE l.status IN ('failed','canceled') OR (l.status='done' AND l.error IS NOT NULL AND l.error NOT LIKE 'Bỏ qua%')) AS failed
		FROM pulls x CROSS JOIN LATERAL (SELECT count(*) AS total,
			count(*) FILTER (WHERE severity='critical') AS critical, count(*) FILTER (WHERE severity='high') AS high,
			count(*) FILTER (WHERE severity='medium') AS medium, count(*) FILTER (WHERE severity='low') AS low,
			count(*) FILTER (WHERE severity='info') AS info
			FROM pr_findings p WHERE p.target_id=x.target_id AND p.pr=x.pr AND `+store.NotIgnored+`) c
		WHERE x.org_id=$1 AND x.target_id=$2 ORDER BY x.updated_at DESC LIMIT 100`, u.OrgID, id)
}

func (s *Server) pullFindings(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	pr, err := strconv.Atoi(r.PathValue("pr"))
	if err != nil || pr < 1 || pr > maxPR {
		return nil, bad("số pull request không hợp lệ")
	}
	return s.Store.Rows(r.Context(), `SELECT p.id, p.plugin, p.rule, p.severity, p.title, p.location, p.line, p.url, p.snippet, p.snippet_start
		FROM pr_findings p WHERE p.org_id=$1 AND p.target_id=$2 AND p.pr=$3 AND `+store.NotIgnored+`
		ORDER BY array_position(ARRAY['critical','high','medium','low','info'], p.severity), p.id LIMIT 200`, u.OrgID, id, pr)
}

// pullResult cho CI hỏi kết quả bằng khóa trigger để chặn merge. Chưa chắc chắn
// thì không bao giờ trả "done".
func (s *Server) pullResult(_ http.ResponseWriter, r *http.Request, _ *user) (any, error) {
	if !s.limit.allow("hook:"+clientIP(r), 60, time.Minute) {
		return nil, httpError{http.StatusTooManyRequests, "gọi quá nhiều, thử lại sau"}
	}
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	pr, _ := strconv.Atoi(r.PathValue("pr"))
	sha := r.URL.Query().Get("sha")
	orgID, ok := s.bearerTarget(r, id)
	if !ok {
		return nil, httpError{http.StatusUnauthorized, "khóa trigger không đúng"}
	}
	var out struct {
		tasks, active, failed int
		counts                []byte
	}
	if err := s.Store.DB.QueryRow(r.Context(), `WITH run AS (SELECT DISTINCT ON (plugin) plugin, status, error FROM tasks
			WHERE org_id=$1 AND target_id=$2 AND pr=$3 AND sha=$4 ORDER BY plugin, id DESC)
		SELECT count(*), count(*) FILTER (WHERE status IN ('queued','running')),
			count(*) FILTER (WHERE status IN ('failed','canceled') OR (status='done' AND error IS NOT NULL AND error NOT LIKE 'Bỏ qua%')),
			(SELECT jsonb_build_object('critical', count(*) FILTER (WHERE severity='critical'), 'high', count(*) FILTER (WHERE severity='high'),
				'medium', count(*) FILTER (WHERE severity='medium'), 'low', count(*) FILTER (WHERE severity='low'), 'info', count(*) FILTER (WHERE severity='info'))
				FROM pr_findings p WHERE p.org_id=$1 AND p.target_id=$2 AND p.pr=$3 AND `+store.NotIgnored+`)
		FROM run`, orgID, id, pr, sha).Scan(&out.tasks, &out.active, &out.failed, &out.counts); err != nil {
		return nil, err
	}
	if out.tasks == 0 {
		return nil, httpError{http.StatusNotFound, "chưa có lượt quét cho commit này"}
	}
	status := "done"
	switch {
	case out.active > 0:
		status = "pending"
	case out.failed > 0:
		status = "failed"
	}
	return map[string]any{"status": status, "findings": json.RawMessage(out.counts)}, nil
}
