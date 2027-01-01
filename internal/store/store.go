// SPDX-License-Identifier: AGPL-3.0-only

// Package store giữ dữ liệu. Mọi truy vấn của khách đều lọc theo org_id.
package store

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maiductuan/crewduva-scan/internal/finding"
)

//go:embed schema.sql
var schema string

var ErrNotFound = errors.New("không tìm thấy")

type Store struct{ DB *pgxpool.Pool }

func Open(ctx context.Context, url string) (*Store, error) {
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

// Rows chạy truy vấn và trả về mỗi dòng dưới dạng map để đưa thẳng ra JSON.
func (s *Store) Rows(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	rows, err := s.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToMap)
	if out == nil {
		out = []map[string]any{}
	}
	return out, err
}

type Task struct {
	ID, OrgID, TargetID int64
	Plugin, Kind, Value string
	Verified            bool
	Ref, Provider       string
	Secret              []byte
	PR                  int    // 0: quét nhánh chính
	Batch               string // chung cho các công cụ được xếp cùng một lượt
}

// Claim lấy một việc đang chờ. Plugin trong exclusive dùng chung cache nên mỗi
// plugin chỉ chạy một việc một lúc; khóa tư vấn làm cho điều kiện đó đúng cả khi
// nhiều worker giành cùng lúc.
func (s *Store) Claim(ctx context.Context, exclusive []string) (*Task, error) {
	var t Task
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727210)`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			WITH next AS (SELECT id FROM tasks q WHERE status='queued'
				AND NOT (q.plugin = ANY(COALESCE($1::text[], '{}')) AND EXISTS (SELECT 1 FROM tasks r WHERE r.status='running' AND r.origin='scan' AND r.plugin=q.plugin))
				ORDER BY (SELECT count(*) FROM tasks r WHERE r.org_id=q.org_id AND r.status='running'), id
				FOR UPDATE SKIP LOCKED LIMIT 1)
			UPDATE tasks SET status='running', started_at=now(), heartbeat_at=now(), progress=NULL FROM next, targets g
			WHERE tasks.id=next.id AND g.id=tasks.target_id
			RETURNING tasks.id, tasks.org_id, tasks.target_id, tasks.plugin, g.kind, g.value, g.verified_at IS NOT NULL, COALESCE(NULLIF(tasks.sha,''), g.ref), g.provider, g.secret, tasks.pr, tasks.created_at::text`, exclusive).
			Scan(&t.ID, &t.OrgID, &t.TargetID, &t.Plugin, &t.Kind, &t.Value, &t.Verified, &t.Ref, &t.Provider, &t.Secret, &t.PR, &t.Batch)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &t, err
}

// Heartbeat báo việc còn sống, ghi tiến độ và cho biết có yêu cầu hủy không.
func (s *Store) Heartbeat(ctx context.Context, id int64, progress *int) (cancel bool, err error) {
	err = s.DB.QueryRow(ctx, `UPDATE tasks SET heartbeat_at=now(), progress=COALESCE($2, progress) WHERE id=$1 RETURNING cancel_requested`, id, progress).Scan(&cancel)
	return cancel, err
}

// RequeueStale trả về hàng đợi những việc mà worker đã ngừng báo sống.
func (s *Store) RequeueStale(ctx context.Context) ([]int64, error) {
	rows, err := s.DB.Query(ctx, `UPDATE tasks SET attempts = attempts + 1,
		status = CASE WHEN cancel_requested THEN 'canceled' WHEN attempts >= 2 THEN 'failed' ELSE 'queued' END,
		error = CASE WHEN attempts >= 2 THEN 'worker dừng giữa chừng 3 lần' END, started_at=NULL, progress=NULL
		WHERE status='running' AND origin='scan' AND (heartbeat_at IS NULL OR heartbeat_at < now() - interval '60 seconds') RETURNING id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// Requeue dùng khi máy chủ tắt giữa chừng.
func (s *Store) Requeue(ctx context.Context, id int64) error {
	_, err := s.DB.Exec(ctx, `UPDATE tasks SET status='queued', started_at=NULL, progress=NULL WHERE id=$1 AND status='running'`, id)
	return err
}

func (s *Store) Canceled(ctx context.Context, id int64) error {
	_, err := s.DB.Exec(ctx, `UPDATE tasks SET status='canceled', finished_at=now() WHERE id=$1`, id)
	return err
}

// Cancel hủy ngay việc đang chờ; việc đang chạy thì worker dừng ở nhịp kế tiếp.
func (s *Store) Cancel(ctx context.Context, orgID, id int64) error {
	tag, err := s.DB.Exec(ctx, `UPDATE tasks SET cancel_requested=true,
		status = CASE WHEN status='queued' THEN 'canceled' ELSE status END,
		finished_at = CASE WHEN status='queued' THEN now() ELSE finished_at END
		WHERE id=$1 AND org_id=$2 AND status IN ('queued','running')`, id, orgID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

func (s *Store) Fail(ctx context.Context, id int64, reason string) error {
	reason = finding.Clean(reason)
	if r := []rune(reason); len(r) > 500 {
		reason = string(r[:500])
	}
	_, err := s.DB.Exec(ctx, `UPDATE tasks SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, reason)
	return err
}

// Complete ghi kết quả một lượt quét trọn vẹn: cái mới thì thêm, cái không còn
// thấy thì đóng, cái đã đóng mà xuất hiện lại thì mở. "ignored" giữ nguyên.
func (s *Store) Complete(ctx context.Context, t *Task, found []finding.Finding, warning string) error {
	warning = finding.Clean(warning)
	err := s.complete(ctx, t, found, warning)
	if err != nil && ctx.Err() == nil {
		return errors.Join(err, s.Fail(ctx, t.ID, "không ghi được kết quả vào database"))
	}
	return err
}

func (s *Store) complete(ctx context.Context, t *Task, found []finding.Finding, warning string) error {
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if t.PR > 0 {
			return completePull(ctx, tx, t, found, warning)
		}
		if err := LockIgnores(ctx, tx, t.OrgID); err != nil {
			return err
		}
		// Khóa mục tiêu để hai lượt quét cùng mục tiêu không đóng nhầm của nhau.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM targets WHERE id=$1 AND org_id=$2 FOR UPDATE`, t.TargetID, t.OrgID); err != nil {
			return err
		}
		seen := make([]string, 0, len(found))
		batch := &pgx.Batch{}
		for _, f := range found {
			seen = append(seen, f.Fingerprint)
			batch.Queue(`INSERT INTO findings (org_id,target_id,plugin,fingerprint,rule,severity,title,location,line,url,snippet,snippet_start)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
				ON CONFLICT (org_id,target_id,plugin,fingerprint) DO UPDATE SET severity=excluded.severity, line=excluded.line, url=excluded.url, snippet=excluded.snippet, snippet_start=excluded.snippet_start,
				last_seen=now(), status=CASE WHEN findings.status='fixed' THEN 'open' ELSE findings.status END`,
				t.OrgID, t.TargetID, t.Plugin, f.Fingerprint, f.Rule, f.Severity, f.Title, f.Location, f.Line, f.URL, f.Snippet, f.SnippetStart)
		}
		if batch.Len() > 0 {
			if err := tx.SendBatch(ctx, batch).Close(); err != nil {
				return err
			}
		}
		// Lượt chưa trọn không được kết luận cái gì đã hết.
		if _, err := tx.Exec(ctx, `UPDATE findings SET status='fixed' WHERE org_id=$1 AND target_id=$2 AND plugin=$3 AND status='open' AND NOT (fingerprint = ANY($4)) AND $5=''`,
			t.OrgID, t.TargetID, t.Plugin, seen, warning); err != nil {
			return err
		}
		if err := ApplyIgnores(ctx, tx, t.OrgID, t.TargetID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE tasks SET status='done', found=$2, error=NULLIF($3,''), finished_at=now() WHERE id=$1`, t.ID, len(found), warning)
		return err
	})
}

// EnqueueDue xếp tác vụ cho mọi tài sản đến hạn quét.
func (s *Store) EnqueueDue(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `
		WITH due AS (SELECT id, org_id, plugins FROM targets WHERE enabled AND every_hours > 0 AND next_run <= now() FOR UPDATE SKIP LOCKED),
		moved AS (UPDATE targets g SET next_run = now() + make_interval(hours => g.every_hours) FROM due WHERE g.id = due.id)
		INSERT INTO tasks (org_id, target_id, plugin)
		SELECT due.org_id, due.id, p FROM due, unnest(due.plugins) p WHERE NOT EXISTS (SELECT 1 FROM tasks t
			WHERE t.target_id = due.id AND t.plugin = p AND t.pr = 0 AND t.status IN ('queued','running'))`)
	return err
}

// Enqueue xếp một tác vụ cho mỗi công cụ, bỏ công cụ đang chờ hoặc đang chạy trên tài sản đó.
func (s *Store) Enqueue(ctx context.Context, orgID, targetID int64, plugins []string) (int64, error) {
	tag, err := s.DB.Exec(ctx, `INSERT INTO tasks (org_id, target_id, plugin)
		SELECT $1, $2, p FROM unnest($3::text[]) p WHERE NOT EXISTS (SELECT 1 FROM tasks t
			WHERE t.target_id = $2 AND t.plugin = p AND t.pr = 0 AND t.status IN ('queued','running'))`, orgID, targetID, plugins)
	return tag.RowsAffected(), err
}

// Pending cho biết lượt quét còn tác vụ chờ hoặc đang chạy không.
func (s *Store) Pending(ctx context.Context, targetID int64, batch string) (waiting bool, err error) {
	err = s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE target_id=$1 AND created_at=$2::timestamptz AND status IN ('queued','running'))`, targetID, batch).Scan(&waiting)
	return waiting, err
}

func (s *Store) SetExtensions(ctx context.Context, targetID int64, exts []string) error {
	_, err := s.DB.Exec(ctx, `UPDATE targets SET exts=$2 WHERE id=$1`, targetID, exts)
	return err
}
