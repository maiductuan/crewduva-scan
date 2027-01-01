// SPDX-License-Identifier: AGPL-3.0-only

//go:build images

package sandbox_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maiductuan/crewduva-scan/internal/finding"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
)

func scanDir(t *testing.T, p *plugin.Plugin, dir string) []finding.Finding {
	t.Helper()
	res, err := sandbox.Run(context.Background(), p, dir, sandbox.Options{})
	if err != nil {
		t.Fatal(err)
	}
	found, err := finding.Parse("sarif", res.Stdout, p.Output.Mapping)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	return found
}

// Mỗi công cụ phải bắt được mã lỗi của từng ngôn ngữ nó nhận và im lặng trước mã an toàn.
func TestSASTLanguages(t *testing.T) {
	all, err := plugin.Load("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := filepath.Abs("testdata/sast")
	for id, want := range map[string][]string{
		"sastops":  {"bad.js", "bad.ts", "bad.tsx", "bad.py", "bad.go", "Bad.java", "Bad.kt", "bad.php", "bad.rb", "Bad.cs"},
		"ast-grep": {"bad.c", "bad.cpp"},
	} {
		t.Run(id, func(t *testing.T) {
			hit := map[string]int{}
			for _, f := range scanDir(t, all[id], dir) {
				// Location dạng "đường/dẫn:dòng".
				name, _, _ := strings.Cut(filepath.Base(f.Location), ":")
				hit[name]++
				if strings.HasPrefix(strings.ToLower(name), "good") {
					t.Errorf("báo nhầm trên mã an toàn: %s %s", f.Rule, f.Location)
				}
			}
			for _, name := range want {
				if hit[name] == 0 {
					t.Error("không bắt được lỗi nào trong", name)
				}
			}
			t.Log(hit)
		})
	}
}

// Kho mã được quét không được tự tắt công cụ hay giấu file bằng cấu hình của nó.
func TestSastopsIgnoresRepoConfig(t *testing.T) {
	all, err := plugin.Load("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	bad, err := os.ReadFile("testdata/sast/bad.js")
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"app.js":               string(bad),
		".gitignore":           "*\n",
		".sastopsignore":       "*\n",
		".deepscanignore":      "*\n",
		".sastops.yml":         "scanners:\n  security:\n    enabled: false\n",
		".sastops.json":        `{"paths":{"exclude":["**/*"]}}`,
		".sastops.config.js":   "process.exit(0)\n",
		"deepscan.config.json": `{"scanners":{"security":{"enabled":false}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found := scanDir(t, all["sastops"], dir)
	if !slices.ContainsFunc(found, func(f finding.Finding) bool { return strings.Contains(f.Location, "app.js") }) {
		t.Fatal("cấu hình trong kho mã đã giấu được lỗi", found)
	}
}
