// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maiductuan/crewduva-scan/internal/store"
)

const maxIgnores = 500

func (s *Server) listIgnores(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	return s.Store.Rows(r.Context(), `SELECT i.id, i.target_id, COALESCE(g.name,'') AS target, i.plugin, i.rule, i.path, i.reason, i.created_by, i.created_at,
			(SELECT count(*) FROM findings f WHERE f.org_id=i.org_id AND f.ignore_id=i.id) AS hidden
		FROM ignores i LEFT JOIN targets g ON g.id=i.target_id WHERE i.org_id=$1 ORDER BY i.id DESC`, u.OrgID)
}

// createIgnore thêm quy tắc ẩn. Quy tắc cho cả tổ chức chỉ quản trị viên được đặt.
func (s *Server) createIgnore(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	var in struct {
		TargetID int64  `json:"targetId"`
		Plugin   string `json:"plugin"`
		Rule     string `json:"rule"`
		Path     string `json:"path"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Rule, in.Path, in.Reason = strings.TrimSpace(in.Rule), strings.TrimSpace(in.Path), strings.TrimSpace(in.Reason)
	for _, v := range []string{in.Plugin, in.Rule, in.Path, in.Reason} {
		if !utf8.ValidString(v) || strings.ContainsRune(v, 0) || len(v) > 500 {
			return nil, bad("nội dung quy tắc quá dài hoặc không hợp lệ")
		}
	}
	if utf8.RuneCountInString(in.Reason) < 5 {
		return nil, bad("ghi lý do ít nhất 5 ký tự")
	}
	if in.Rule == "" && in.Path == "" {
		return nil, bad("cần mã lỗi hoặc đường dẫn")
	}
	// Mẫu chỉ toàn dấu sao sẽ giấu mọi thứ.
	if in.Path != "" && strings.Trim(in.Path, "*?/.") == "" {
		return nil, bad("mẫu đường dẫn quá rộng")
	}
	if in.TargetID == 0 && u.Role != "admin" {
		return nil, httpError{http.StatusForbidden, "chỉ quản trị viên đặt quy tắc cho cả tổ chức"}
	}
	regex := ""
	if in.Path != "" {
		regex = store.PathRegex(in.Path)
	}
	var id int64
	err := pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := store.LockIgnores(ctx, tx, u.OrgID); err != nil {
			return err
		}
		var count int
		var found bool
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM ignores WHERE org_id=$1),
			$2=0 OR EXISTS (SELECT 1 FROM targets WHERE org_id=$1 AND id=$2)`, u.OrgID, in.TargetID).Scan(&count, &found); err != nil {
			return err
		}
		if !found {
			return pgx.ErrNoRows
		}
		if count >= maxIgnores {
			return conflict("đã có quá nhiều quy tắc ẩn")
		}
		if err := tx.QueryRow(ctx, `INSERT INTO ignores (org_id,target_id,plugin,rule,path,path_regex,reason,created_by)
			VALUES ($1,NULLIF($2,0),$3,$4,$5,$6,$7,$8) RETURNING id`, u.OrgID, in.TargetID, in.Plugin, in.Rule, in.Path, regex, in.Reason, u.Email).Scan(&id); err != nil {
			return err
		}
		return store.ApplyIgnores(ctx, tx, u.OrgID, in.TargetID)
	})
	if err != nil {
		return nil, err
	}
	return map[string]int64{"id": id}, nil
}

func (s *Server) deleteIgnore(_ http.ResponseWriter, r *http.Request, u *user) (any, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, bad("mã không hợp lệ")
	}
	err = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := store.LockIgnores(ctx, tx, u.OrgID); err != nil {
			return err
		}
		var orgWide bool
		if err := tx.QueryRow(ctx, `SELECT target_id IS NULL FROM ignores WHERE id=$1 AND org_id=$2`, id, u.OrgID).Scan(&orgWide); err != nil {
			return err
		}
		if orgWide && u.Role != "admin" {
			return httpError{http.StatusForbidden, "chỉ quản trị viên gỡ quy tắc của cả tổ chức"}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ignores WHERE id=$1 AND org_id=$2`, id, u.OrgID); err != nil {
			return err
		}
		// Quy tắc khác có thể vẫn khớp.
		return store.ApplyIgnores(ctx, tx, u.OrgID, 0)
	})
	return map[string]bool{"ok": true}, err
}
