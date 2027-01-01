// SPDX-License-Identifier: AGPL-3.0-only

package target

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestExtensions(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a.go", "src/B.PY", "node_modules/x/c.js", "vendor/d.rb", "README"} {
		p := filepath.Join(dir, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Extensions(dir)
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{".go", ".py"}) {
		t.Fatal(got, err)
	}
	if got, _ := Extensions(t.TempDir()); got == nil || len(got) != 0 {
		t.Fatal("thư mục rỗng phải cho mảng rỗng, không phải nil (chưa biết)", got)
	}
}
