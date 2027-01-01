// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/finding"
	"github.com/maiductuan/crewduva-scan/internal/i18n"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/store"
	"github.com/maiductuan/crewduva-scan/internal/target"
)

// Targets gom phần phụ thuộc bên ngoài để kiểm thử thay được.
type Targets struct {
	SourceRoot string
	Resolve    target.Resolver
	LookupTXT  func(ctx context.Context, name string) ([]string, error)
}

func DefaultTargets(sourceRoot string) Targets {
	return Targets{sourceRoot, target.Resolve, net.DefaultResolver.LookupTXT}
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N} ._/:@-]{1,120}$`)

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (s *Server) listPlugins(_ http.ResponseWriter, r *http.Request, _ *user) (any, error) {
	out := []map[string]any{}
	for _, p := range plugin.Sorted(s.Plugins) {
		name := p.Name // mô tả ngắn của công cụ
		if i18n.Lang(r) == "en" {
			name = i18n.English(name)
		}
		out = append(out, map[string]any{"files": p.Files, "id": p.ID, "name": name, "target": p.Target, "category": p.Category, "mode": p.Mode, "license": p.License})
	}
	return out, nil
}

// Giá trị của mục tiêu mã nguồn là đường dẫn trên máy chủ nên không trả ra ngoài.
func (s *Server) listTargets(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	return s.Store.Rows(r.Context(), `SELECT g.id, g.exts, g.plugins, g.every_hours, g.next_run, g.enabled, g.hook_hash IS NOT NULL AS has_hook, g.kind, g.name, CASE WHEN g.kind='source' THEN '' ELSE g.value END AS value, g.ref, g.provider, g.secret IS NOT NULL AS has_token,
		CASE WHEN g.kind IN ('domain','url') THEN g.verify_token ELSE '' END AS token, g.verified_at IS NOT NULL AS verified, g.value <> '' AS scannable, g.created_at,
		c.open, c.critical, c.high, c.medium, c.low, c.info,
		(SELECT count(*) FROM findings f WHERE f.org_id=g.org_id AND f.target_id=g.id AND f.ignore_id IS NOT NULL) AS hidden,
		(SELECT max(finished_at) FROM tasks t WHERE t.target_id=g.id AND t.origin='scan' AND t.pr=0) AS last_scan,
		(SELECT count(*) FROM tasks t WHERE t.target_id=g.id AND t.pr=0 AND t.status IN ('queued','running')) AS active
		FROM targets g CROSS JOIN LATERAL (SELECT count(*) AS open,
			count(*) FILTER (WHERE severity='critical') AS critical, count(*) FILTER (WHERE severity='high') AS high,
			count(*) FILTER (WHERE severity='medium') AS medium, count(*) FILTER (WHERE severity='low') AS low,
			count(*) FILTER (WHERE severity='info') AS info
			FROM findings f WHERE f.org_id=g.org_id AND f.target_id=g.id AND f.status='open' AND f.ignore_id IS NULL) c
		WHERE g.org_id=$1 ORDER BY g.id DESC`, u.OrgID)
}

func (s *Server) insertTarget(ctx context.Context, orgID int64, kind, name, value string) (int64, error) {
	var id int64
	err := s.Store.DB.QueryRow(ctx, `INSERT INTO targets (org_id,kind,name,value,verify_token) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		orgID, kind, name, value, "crewduva-verify="+rand.Text()).Scan(&id)
	return id, err
}

func (s *Server) createTarget(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct{ Kind, Value, Ref, Token, Provider string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Kind == "git" {
		return s.createRepo(r.Context(), u.OrgID, in.Value, in.Provider, strings.TrimSpace(in.Ref), strings.TrimSpace(in.Token))
	}
	// Mã nguồn chỉ được tạo bằng tải lên: đường dẫn do khách gõ sẽ đọc được máy chủ.
	if !slices.Contains([]string{"image", "domain", "url"}, in.Kind) {
		return nil, bad("loại mục tiêu không hỗ trợ")
	}
	value, err := target.Check(r.Context(), in.Kind, strings.TrimSpace(in.Value), s.Targets.Resolve)
	if err != nil {
		return nil, bad(err.Error())
	}
	id, err := s.insertTarget(r.Context(), u.OrgID, in.Kind, value, value)
	return map[string]int64{"id": id}, err
}

var refRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)

func (s *Server) createRepo(ctx context.Context, orgID int64, raw, provider, ref, token string) (any, error) {
	address, provider, err := repo.Detect(raw, provider)
	if err != nil {
		return nil, bad(err.Error())
	}
	if !refRe.MatchString(ref) || strings.Contains(ref, "..") || len(token) > 500 || strings.ContainsAny(token, " \r\n") {
		return nil, bad("nhánh hoặc khóa đọc không hợp lệ")
	}
	var sealed []byte
	if token != "" {
		sealed = s.Secrets.Seal(token, address)
	}
	var id int64
	name := strings.TrimPrefix(address, "https://")
	err = s.Store.DB.QueryRow(ctx, `INSERT INTO targets (org_id,kind,name,value,verify_token,ref,provider,secret) VALUES ($1,'git',$2,$3,'',$4,$5,$6) RETURNING id`,
		orgID, name, address, ref, provider, sealed).Scan(&id)
	return map[string]int64{"id": id}, err
}

func (s *Server) uploadSource(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !nameRe.MatchString(name) {
		return nil, bad("tên mục tiêu không hợp lệ")
	}
	if s.uploads.Add(1) > 2 {
		s.uploads.Add(-1)
		return nil, httpError{http.StatusTooManyRequests, "đang có nhiều lượt tải lên, thử lại sau"}
	}
	defer s.uploads.Add(-1)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, bad("file quá lớn hoặc tải dở")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, bad("cần file .zip")
	}
	parent := filepath.Join(s.Targets.SourceRoot, strconv.FormatInt(u.OrgID, 10))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "src-")
	if err != nil {
		return nil, err
	}
	id, err := func() (int64, error) {
		if err := os.Chmod(dir, 0o755); err != nil {
			return 0, err
		}
		if err := unzip(archive, dir); err != nil {
			return 0, err
		}
		exts, err := target.Extensions(dir)
		if err != nil {
			return 0, err
		}
		id, err := s.insertTarget(r.Context(), u.OrgID, "source", name, dir)
		if err != nil {
			return 0, err
		}
		return id, s.Store.SetExtensions(r.Context(), id, exts)
	}()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return map[string]int64{"id": id}, nil
}

func (s *Server) verifyTarget(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var kind, value, token string
	err = s.Store.DB.QueryRow(r.Context(), `SELECT kind,value,verify_token FROM targets WHERE id=$1 AND org_id=$2`, id, u.OrgID).Scan(&kind, &value, &token)
	if err != nil {
		return nil, err
	}
	host := value
	if kind == "url" {
		_, rest, _ := strings.Cut(value, "://")
		host, _, _ = strings.Cut(rest, "/")
		host, _, _ = strings.Cut(host, ":")
	} else if kind != "domain" {
		return nil, bad("loại mục tiêu này không cần xác minh")
	}
	records, err := s.Targets.LookupTXT(r.Context(), "_crewduva."+host)
	if err != nil || !slices.Contains(records, token) {
		return nil, conflict("chưa thấy bản ghi TXT _crewduva." + host)
	}
	_, err = s.Store.DB.Exec(r.Context(), `UPDATE targets SET verified_at=now() WHERE id=$1 AND org_id=$2`, id, u.OrgID)
	return map[string]bool{"ok": true}, err
}

func (s *Server) listTasks(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	return s.Store.Rows(r.Context(), `SELECT t.id, t.target_id, t.pr, t.sha, t.plugin, t.origin, t.status, t.error, t.found, t.created_at, g.name AS target,
		t.progress, t.cancel_requested AS canceling,
		extract(epoch FROM COALESCE(t.finished_at, now()) - t.started_at)::float8 AS seconds
		FROM tasks t JOIN targets g ON g.id=t.target_id WHERE t.org_id=$1 ORDER BY t.id DESC LIMIT 300`, u.OrgID)
}

// scannable: mục tiêu của tổ chức này có quét được bằng plugin này không.
func (s *Server) scannable(ctx context.Context, orgID, targetID int64, pluginID string) error {
	var kind, value string
	var verified bool
	var exts []string
	err := s.Store.DB.QueryRow(ctx, `SELECT kind, value, verified_at IS NOT NULL, exts FROM targets WHERE id=$1 AND org_id=$2`, targetID, orgID).Scan(&kind, &value, &verified, &exts)
	if err != nil {
		return err
	}
	if value == "" {
		return conflict("tài sản này chỉ có báo cáo nhập vào; hãy tải mã nguồn lên để quét")
	}
	p := s.Plugins[pluginID]
	if p == nil || !p.Accepts(kind) {
		return bad("công cụ không hợp với mục tiêu")
	}
	if !p.Reads(exts) {
		return bad("mã nguồn này không có file mà công cụ đọc được")
	}
	if p.Mode == "active" && !verified {
		return conflict("quét chủ động cần xác minh quyền sở hữu mục tiêu trước")
	}
	return nil
}

func (s *Server) createTask(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct {
		TargetID int64  `json:"targetId"`
		Plugin   string `json:"plugin"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := s.scannable(r.Context(), u.OrgID, in.TargetID, in.Plugin); err != nil {
		return nil, err
	}
	var queued int
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM tasks WHERE org_id=$1 AND status IN ('queued','running')`, u.OrgID).Scan(&queued); err != nil {
		return nil, err
	}
	if queued >= maxQueued {
		return nil, httpError{http.StatusTooManyRequests, "đang có quá nhiều tác vụ chờ"}
	}
	var id int64
	err := s.Store.DB.QueryRow(r.Context(), `INSERT INTO tasks (org_id,target_id,plugin) VALUES ($1,$2,$3) RETURNING id`, u.OrgID, in.TargetID, in.Plugin).Scan(&id)
	return map[string]int64{"id": id}, err
}

func (s *Server) cancelTask(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, s.Store.Cancel(r.Context(), u.OrgID, id)
}

var toolRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

// importReport nhận báo cáo SARIF do CI hoặc máy của khách tạo ra.
func (s *Server) importReport(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct {
		Target string          `json:"target"`
		Tool   string          `json:"tool"`
		SARIF  json.RawMessage `json:"sarif"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Target = strings.TrimSpace(in.Target)
	if !nameRe.MatchString(in.Target) || !toolRe.MatchString(in.Tool) {
		return nil, bad("tên mục tiêu hoặc tên công cụ không hợp lệ")
	}
	var fallback finding.Severity
	if p := s.Plugins[in.Tool]; p != nil {
		fallback = finding.Severity(p.Output.Mapping.Default)
	}
	found, err := finding.SARIF(in.SARIF, fallback)
	if err != nil {
		return nil, bad(err.Error())
	}
	if len(found) > 5000 {
		return nil, bad("quá 5000 phát hiện trong một báo cáo")
	}
	// Tách khỏi plugin của nền tảng để bản nhập không đóng phát hiện của lượt quét thật.
	t := &store.Task{OrgID: u.OrgID, Plugin: "import:" + in.Tool}
	// Báo cáo đã nhận đủ: CI ngắt kết nối giữa chừng cũng phải ghi xong, không để
	// lại tác vụ "đang chạy" mãi.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	err = s.Store.DB.QueryRow(r.Context(), `SELECT id FROM targets WHERE org_id=$1 AND name=$2 ORDER BY id LIMIT 1`, u.OrgID, in.Target).Scan(&t.TargetID)
	if err != nil {
		if t.TargetID, err = s.insertTarget(r.Context(), u.OrgID, "source", in.Target, ""); err != nil {
			return nil, err
		}
	}
	err = s.Store.DB.QueryRow(r.Context(), `INSERT INTO tasks (org_id,target_id,plugin,origin,status,started_at)
		VALUES ($1,$2,$3,'import','running',now()) RETURNING id`, u.OrgID, t.TargetID, t.Plugin).Scan(&t.ID)
	if err != nil {
		return nil, err
	}
	normalized := finding.Normalize(t.Plugin, found)
	return map[string]any{"task": t.ID, "found": len(normalized)}, s.Store.Complete(r.Context(), t, normalized, "")
}

// findingFilter dựng điều kiện lọc chung cho danh sách và bảng tóm tắt.
// $1 tổ chức, $2 mức độ, $3 trạng thái, $4 từ khóa, $5 nhóm, $6 plugin trong nhóm,
// $10 và $11: khoảng thời gian phát hiện lần đầu, [from, to).
func (s *Server) findingFilter(r *http.Request, orgID int64, severity string) (string, []any) {
	q := r.URL.Query()
	// Nhóm suy từ plugin, kể cả báo cáo nhập vào từ cùng công cụ.
	category, plugins := q.Get("category"), []string{}
	for id, p := range s.Plugins {
		if p.Category == category {
			plugins = append(plugins, id, "import:"+id)
		}
	}
	target, _ := strconv.ParseInt(q.Get("target"), 10, 64)
	// Mốc giờ sai định dạng thì coi như không lọc.
	instant := func(key string) string {
		if t, err := time.Parse(time.RFC3339, q.Get(key)); err == nil {
			return t.Format(time.RFC3339)
		}
		return ""
	}
	return `FROM findings f JOIN targets g ON g.id=f.target_id
		WHERE f.org_id=$1 AND ($2='' OR f.severity=$2)
		AND CASE WHEN $3='suppressed' THEN f.ignore_id IS NOT NULL ELSE f.ignore_id IS NULL AND ($3='' OR f.status=$3) END
		AND ($4='' OR f.title ILIKE '%'||$4||'%' OR f.location ILIKE '%'||$4||'%' OR f.rule ILIKE '%'||$4||'%')
		AND ($5='' OR f.plugin = ANY($6)) AND ($7=0 OR f.target_id=$7) AND ($8='' OR f.rule=$8) AND ($9='' OR f.plugin=$9)
		AND ($10::text='' OR f.first_seen >= NULLIF($10::text,'')::timestamptz) AND ($11::text='' OR f.first_seen < NULLIF($11::text,'')::timestamptz)`,
		[]any{orgID, severity, q.Get("status"), q.Get("q"), category, plugins, target, q.Get("rule"), q.Get("plugin"), instant("from"), instant("to")}
}

func (s *Server) listFindings(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	where, args := s.findingFilter(r, u.OrgID, r.URL.Query().Get("severity"))
	return s.Store.Rows(r.Context(), `SELECT f.id, f.plugin, f.rule, f.severity, f.title, f.location, f.line, f.url, f.status, f.first_seen, f.last_seen, f.target_id, f.snippet, f.snippet_start,
		(SELECT reason FROM ignores i WHERE i.id=f.ignore_id) AS ignored_reason, g.name AS target,
		count(*) OVER () AS total `+where+`
		ORDER BY array_position(ARRAY['critical','high','medium','low','info'], f.severity), f.id DESC LIMIT 50 OFFSET $12`,
		append(args, max(offset, 0))...)
}

// Gom theo loại lỗi: một dòng cho mỗi luật của mỗi công cụ, cùng bộ lọc với danh sách.
func (s *Server) groupFindings(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	where, args := s.findingFilter(r, u.OrgID, r.URL.Query().Get("severity"))
	return s.Store.Rows(r.Context(), `SELECT f.severity, f.plugin, f.rule, min(f.title) AS title, count(*) AS n,
		count(DISTINCT f.target_id) AS targets, count(*) OVER () AS total `+where+`
		GROUP BY f.severity, f.plugin, f.rule
		ORDER BY array_position(ARRAY['critical','high','medium','low','info'], f.severity), n DESC, f.rule, f.plugin
		LIMIT 50 OFFSET $12`, append(args, max(offset, 0))...)
}

// Đổi trạng thái nhiều phát hiện một lượt.
func (s *Server) setStatuses(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"open", "ignored", "fixed"}, in.Status) {
		return nil, bad("trạng thái không hợp lệ")
	}
	if len(in.IDs) == 0 || len(in.IDs) > 500 {
		return nil, bad("chọn từ 1 đến 500 phát hiện")
	}
	tag, err := s.Store.DB.Exec(r.Context(), `UPDATE findings SET status=$3 WHERE org_id=$1 AND id = ANY($2)`, u.OrgID, in.IDs, in.Status)
	return map[string]int64{"changed": tag.RowsAffected()}, err
}

// Số lượng theo mức độ, cùng bộ lọc trừ chính mức độ, để bảng tóm tắt bấm được.
func (s *Server) summarizeFindings(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	where, args := s.findingFilter(r, u.OrgID, "")
	return s.Store.Rows(r.Context(), `SELECT f.severity, count(*) AS n `+where+` GROUP BY f.severity`, args...)
}

func (s *Server) setStatus(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct{ Status string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"open", "ignored", "fixed"}, in.Status) {
		return nil, bad("trạng thái không hợp lệ")
	}
	tag, err := s.Store.DB.Exec(r.Context(), `UPDATE findings SET status=$3 WHERE id=$1 AND org_id=$2`, id, u.OrgID, in.Status)
	if err == nil && tag.RowsAffected() == 0 {
		err = store.ErrNotFound
	}
	return map[string]bool{"ok": true}, err
}

func (s *Server) overview(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	ctx := r.Context()
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days != 7 && days != 90 {
		days = 30
	}
	// Cùng bộ lọc với trang Phát hiện: tài sản, nhóm lỗi, mức độ.
	filter := func(status, severity string) (string, []any) {
		q := r.URL.Query()
		q.Set("status", status)
		req := r.Clone(ctx)
		req.URL.RawQuery = url.Values{"status": {status}, "target": {q.Get("target")}, "category": {q.Get("category")}, "from": {q.Get("from")}, "to": {q.Get("to")}}.Encode()
		return s.findingFilter(req, u.OrgID, severity)
	}
	picked := r.URL.Query().Get("severity")
	// Bảng theo mức độ bỏ qua bộ lọc mức độ, để còn bấm sang mức khác.
	allLevels, allArgs := filter("open", "")
	where, args := filter("open", picked)
	fixed, fixedArgs := filter("fixed", picked)
	totals, err := s.Store.Rows(ctx, `SELECT
		(SELECT count(*) FROM tasks WHERE org_id=$1 AND status IN ('queued','running')) AS active,
		(SELECT count(*) FROM tasks WHERE org_id=$1) AS tasks,
		(SELECT count(*) FROM tasks WHERE org_id=$1 AND status='failed') AS failed,
		(SELECT count(*) FROM targets WHERE org_id=$1) AS targets`, u.OrgID)
	if err != nil {
		return nil, err
	}
	for key, query := range map[string]struct {
		where string
		args  []any
	}{"open": {where, args}, "fixed": {fixed, fixedArgs}} {
		rows, err := s.Store.Rows(ctx, `SELECT count(*) AS n `+query.where, query.args...)
		if err != nil {
			return nil, err
		}
		totals[0][key] = rows[0]["n"]
	}
	severity, err := s.Store.Rows(ctx, `SELECT f.severity, count(*) AS n `+allLevels+` GROUP BY 1`, allArgs...)
	if err != nil {
		return nil, err
	}
	series, err := s.Store.Rows(ctx, `SELECT to_char(d,'YYYY-MM-DD') AS day, x.severity, count(x.id) AS n
		FROM generate_series(current_date - ($12::int - 1), current_date, '1 day') d
		LEFT JOIN (SELECT f.id, f.severity, f.first_seen `+strings.Replace(where, "($3='' OR f.status=$3)", "($3='' OR true)", 1)+`) x
			ON x.first_seen >= d AND x.first_seen < d + interval '1 day'
		GROUP BY d, x.severity ORDER BY d`, append(slices.Clone(args), days)...)
	if err != nil {
		return nil, err
	}
	const levels = ` count(*) AS n, count(*) FILTER (WHERE f.severity='critical') AS critical, count(*) FILTER (WHERE f.severity='high') AS high,
		count(*) FILTER (WHERE f.severity='medium') AS medium, count(*) FILTER (WHERE f.severity='low') AS low, count(*) FILTER (WHERE f.severity='info') AS info `
	byPlugin, err := s.Store.Rows(ctx, `SELECT f.plugin,`+levels+where+` GROUP BY 1 ORDER BY n DESC`, args...)
	if err != nil {
		return nil, err
	}
	// Hai công cụ cùng báo một CVE ở cùng chỗ chỉ tính một lần.
	cves, err := s.Store.Rows(ctx, `SELECT f.rule, (array_agg(f.severity ORDER BY array_position(ARRAY['critical','high','medium','low','info'], f.severity)))[1] AS severity,
		(array_agg(f.title ORDER BY length(f.title) DESC))[1] AS title,
		count(DISTINCT f.target_id) AS targets, count(DISTINCT (f.target_id, f.location)) AS places, count(*) OVER () AS total `+where+`
		AND f.rule ~ '^(CVE|GHSA)-' GROUP BY f.rule
		ORDER BY min(array_position(ARRAY['critical','high','medium','low','info'], f.severity)), targets DESC, places DESC, f.rule DESC LIMIT 10`, args...)
	if err != nil {
		return nil, err
	}
	files, err := s.Store.Rows(ctx, `SELECT f.target_id, g.name AS target, f.location,`+levels+where+`
		GROUP BY 1,2,3 ORDER BY critical DESC, high DESC, n DESC LIMIT 8`, args...)
	if err != nil {
		return nil, err
	}
	recent, err := s.Store.Rows(ctx, `SELECT t.id, t.plugin, t.status, t.found, t.created_at, g.name AS target
		FROM tasks t JOIN targets g ON g.id=t.target_id WHERE t.org_id=$1 ORDER BY t.id DESC LIMIT 6`, u.OrgID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"totals": totals[0], "severity": severity, "series": series, "recent": recent, "plugins": byPlugin, "cves": cves, "files": files}, nil
}
