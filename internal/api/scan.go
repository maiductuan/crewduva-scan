// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/rand"
	"net/http"
	"slices"
)

// Số tác vụ một tổ chức được xếp hàng và chạy cùng lúc.
const maxQueued = 50

// Cấu hình quét của một tài sản: công cụ nào, bao lâu một lần, có tự chạy không.
func (s *Server) saveScanConfig(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Plugins    []string `json:"plugins"`
		EveryHours int      `json:"everyHours"`
		Enabled    bool     `json:"enabled"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	slices.Sort(in.Plugins)
	plugins := slices.AppendSeq([]string{}, slices.Values(slices.Compact(in.Plugins)))
	if len(plugins) > 30 {
		return nil, bad("quá nhiều công cụ")
	}
	if in.EveryHours < 0 || in.EveryHours > 720 {
		return nil, bad("chu kỳ tối đa 30 ngày")
	}
	if in.EveryHours > 0 && len(plugins) == 0 {
		return nil, bad("chọn ít nhất một công cụ trước khi đặt lịch")
	}
	var found bool
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT true FROM targets WHERE id=$1 AND org_id=$2`, id, u.OrgID).Scan(&found); err != nil {
		return nil, err
	}
	for _, p := range plugins {
		if err := s.scannable(r.Context(), u.OrgID, id, p); err != nil {
			return nil, err
		}
	}
	if in.EveryHours > 0 {
		var others int
		if err := s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM targets WHERE org_id=$1 AND every_hours>0 AND id<>$2`, u.OrgID, id).Scan(&others); err != nil {
			return nil, err
		}
		if others >= 50 {
			return nil, conflict("tối đa 50 tài sản có lịch quét")
		}
	}
	_, err = s.Store.DB.Exec(r.Context(), `UPDATE targets SET plugins=$3, every_hours=$4, enabled=$5,
		next_run = CASE WHEN $4=0 THEN NULL WHEN every_hours=$4 THEN next_run ELSE now() END
		WHERE id=$1 AND org_id=$2`, id, u.OrgID, plugins, in.EveryHours, in.Enabled)
	return map[string]bool{"ok": true}, err
}

// queue xếp mọi công cụ đã chọn của tài sản, bỏ công cụ đang chờ hoặc đang chạy.
func (s *Server) queue(ctx context.Context, orgID, targetID int64) (any, error) {
	var plugins []string
	var queued int
	err := s.Store.DB.QueryRow(ctx, `SELECT plugins, (SELECT count(*) FROM tasks WHERE org_id=$2 AND status IN ('queued','running'))
		FROM targets WHERE id=$1 AND org_id=$2`, targetID, orgID).Scan(&plugins, &queued)
	if err != nil {
		return nil, err
	}
	if len(plugins) == 0 {
		return nil, bad("tài sản chưa chọn công cụ quét")
	}
	if queued+len(plugins) > maxQueued {
		return nil, httpError{http.StatusTooManyRequests, "đang có quá nhiều tác vụ chờ"}
	}
	n, err := s.Store.Enqueue(ctx, orgID, targetID, plugins)
	return map[string]int64{"queued": n}, err
}

func (s *Server) scanNow(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.queue(r.Context(), u.OrgID, id)
}

// Khóa trigger chỉ làm được một việc: chạy cấu hình quét của đúng một tài sản.
func (s *Server) createHook(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	key := "crewduvahook_" + rand.Text()
	// Chữ ký của GitHub cần chính khóa, nên lưu thêm bản mã hóa.
	tag, err := s.Store.DB.Exec(r.Context(), `UPDATE targets SET hook_hash=$3, hook_secret=$4 WHERE id=$1 AND org_id=$2`,
		id, u.OrgID, hashToken(key), s.Secrets.Seal(key, hookContext(id)))
	if err == nil && tag.RowsAffected() == 0 {
		return nil, httpError{http.StatusNotFound, "không tìm thấy"}
	}
	return map[string]string{"key": key}, err
}

func (s *Server) deleteHook(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	_, err = s.Store.DB.Exec(r.Context(), `UPDATE targets SET hook_hash=NULL, hook_secret=NULL WHERE id=$1 AND org_id=$2`, id, u.OrgID)
	return map[string]bool{"ok": true}, err
}
