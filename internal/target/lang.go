// SPDX-License-Identifier: AGPL-3.0-only

package target

import (
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// Extensions liệt kê đuôi file có trong mã nguồn, để chỉ mời công cụ đọc được
// thứ đang có. Bỏ thư viện đi kèm; không đi theo liên kết tượng trưng.
func Extensions(dir string) ([]string, error) {
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != dir && (n == "node_modules" || n == "vendor" || n == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		// Giới hạn để kho mã cố ý đặt tên lạ không làm phình database.
		if e := strings.ToLower(filepath.Ext(d.Name())); e != "" && len(e) <= 10 && len(seen) < 500 {
			seen[e] = true
		}
		return nil
	})
	return slices.AppendSeq([]string{}, maps.Keys(seen)), err
}
