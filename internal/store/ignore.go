// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PathRegex đổi mẫu kiểu gitignore thành biểu thức: * trong một cấp, ** qua nhiều cấp.
// Mẫu không có dấu / khớp tên ở bất kỳ cấp nào; mẫu kết thúc bằng / là cả thư mục.
func PathRegex(pattern string) string {
	var b strings.Builder
	b.WriteString("^")
	if !strings.Contains(strings.TrimSuffix(pattern, "/"), "/") {
		b.WriteString("(.*/)?")
	}
	pattern = strings.TrimPrefix(pattern, "/") // dấu / ở đầu: tính từ gốc
	for i := 0; i < len(pattern); {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			b.WriteString("(.*/)?")
			i += 3
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i += 2
		case pattern[i] == '*':
			b.WriteString("[^/]*")
			i++
		case pattern[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			// Giữ nguyên byte của chữ nhiều byte.
			if pattern[i] < 0x80 {
				b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
			} else {
				b.WriteByte(pattern[i])
			}
			i++
		}
	}
	if strings.HasSuffix(pattern, "/") {
		b.WriteString(".*")
	}
	b.WriteString("$")
	return b.String()
}

// LockIgnores buộc lượt ghi kết quả quét và thay đổi quy tắc chạy lần lượt trong
// một tổ chức, để không phát hiện nào lọt giữa hai bên.
func LockIgnores(ctx context.Context, tx pgx.Tx, orgID int64) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727211, $1::int)`, int32(orgID))
	return err
}

// ApplyIgnores gắn lại quy tắc cho mọi phát hiện của tổ chức; targetID 0 là mọi tài sản.
func ApplyIgnores(ctx context.Context, tx pgx.Tx, orgID, targetID int64) error {
	_, err := tx.Exec(ctx, `UPDATE findings f SET ignore_id=m.id FROM (
			SELECT x.id AS finding, (SELECT i.id FROM ignores i WHERE i.org_id=x.org_id
				AND (i.target_id IS NULL OR i.target_id=x.target_id)
				AND (i.plugin='' OR i.plugin=x.plugin) AND (i.rule='' OR i.rule=x.rule)
				AND (i.path_regex='' OR x.location ~ i.path_regex)
				ORDER BY i.id LIMIT 1) AS id
			FROM findings x WHERE x.org_id=$1 AND ($2=0 OR x.target_id=$2)) m
		WHERE f.id=m.finding AND f.ignore_id IS DISTINCT FROM m.id`, orgID, targetID)
	return err
}
