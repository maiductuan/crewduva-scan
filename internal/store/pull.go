// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/maiductuan/crewduva-scan/internal/finding"
)

// NotIgnored lọc bỏ khỏi pr_findings p những lỗi bị quy tắc ẩn.
const NotIgnored = ` NOT EXISTS (SELECT 1 FROM ignores i WHERE i.org_id=p.org_id AND (i.target_id IS NULL OR i.target_id=p.target_id)
		AND (i.plugin='' OR i.plugin=p.plugin) AND (i.rule='' OR i.rule=p.rule) AND (i.path_regex='' OR p.location ~ i.path_regex))`

// Pull là một commit của pull request cần quét.
type Pull struct {
	Number     int
	SHA, Title string
	Base       string // nhánh đích
}

// EnqueuePull xếp tác vụ cho commit mới nhất và dừng việc còn dở của commit cũ.
func (s *Store) EnqueuePull(ctx context.Context, orgID, targetID int64, p Pull, plugins []string) (queued int64, err error) {
	err = pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO pulls (org_id,target_id,pr,sha,title,base) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (target_id,pr) DO UPDATE SET sha=excluded.sha, title=COALESCE(NULLIF(excluded.title,''), pulls.title), base=COALESCE(NULLIF(excluded.base,''), pulls.base), updated_at=now()`, orgID, targetID, p.Number, p.SHA, finding.Clean(p.Title), finding.Clean(p.Base)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tasks SET cancel_requested=true,
				status = CASE WHEN status='queued' THEN 'canceled' ELSE status END,
				finished_at = CASE WHEN status='queued' THEN now() ELSE finished_at END
			WHERE org_id=$1 AND target_id=$2 AND pr=$3 AND sha<>$4 AND status IN ('queued','running')`, orgID, targetID, p.Number, p.SHA); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO tasks (org_id, target_id, plugin, pr, sha)
			SELECT $1, $2, x, $3, $4 FROM unnest($5::text[]) x WHERE NOT EXISTS (SELECT 1 FROM tasks t
				WHERE t.target_id=$2 AND t.plugin=x AND t.pr=$3 AND t.sha=$4 AND t.status IN ('queued','running'))`,
			orgID, targetID, p.Number, p.SHA, plugins)
		queued = tag.RowsAffected()
		return err
	})
	return queued, err
}

// completePull thay kết quả của một công cụ cho pull request.
func completePull(ctx context.Context, tx pgx.Tx, t *Task, found []finding.Finding, warning string) error {
	// Commit cũ chạy xong muộn không được ghi đè kết quả của commit mới.
	var stale bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE target_id=$1 AND pr=$2 AND plugin=$3 AND id>$4)`,
		t.TargetID, t.PR, t.Plugin, t.ID).Scan(&stale); err != nil {
		return err
	}
	if !stale {
		batch := &pgx.Batch{}
		batch.Queue(`DELETE FROM pr_findings WHERE org_id=$1 AND target_id=$2 AND pr=$3 AND plugin=$4`, t.OrgID, t.TargetID, t.PR, t.Plugin)
		for _, f := range found {
			batch.Queue(`INSERT INTO pr_findings (org_id,target_id,pr,plugin,fingerprint,rule,severity,title,location,line,url,snippet,snippet_start)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT DO NOTHING`,
				t.OrgID, t.TargetID, t.PR, t.Plugin, f.Fingerprint, f.Rule, f.Severity, f.Title, f.Location, f.Line, f.URL, f.Snippet, f.SnippetStart)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE tasks SET status='done', found=$2, error=NULLIF($3,''), finished_at=now() WHERE id=$1`, t.ID, len(found), warning)
	return err
}
