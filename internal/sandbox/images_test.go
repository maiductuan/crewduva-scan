// SPDX-License-Identifier: AGPL-3.0-only

//go:build images

// Chạy mọi plugin bằng image thật trên dữ liệu dựng sẵn. Cần mạng và vài GB:
// go test -tags images -timeout 60m ./internal/sandbox
package sandbox_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/maiductuan/crewduva-scan/internal/finding"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEveryPluginFindsSomething(t *testing.T) {
	all, err := plugin.Load("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Chmod(src, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, src, "go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/net v0.17.0\n)\n")
	write(t, src, "package-lock.json", `{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}`)
	write(t, src, "Dockerfile", "FROM alpine:latest\nRUN apk add curl\n")
	write(t, src, "leak.env", "aws_access_key_id=AKIA"+"Z7QK3MXW2HPL5RTN\n") // khóa giả, ghép lại để không bị quét nhầm

	write(t, src, "main.go", "package main\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n\n\t\"github.com/google/uuid\"\n)\n\nvar db *sql.DB\n\nfunc main() {\n\thttp.HandleFunc(\"/\", func(_ http.ResponseWriter, r *http.Request) {\n\t\t_ = uuid.NewString()\n\t\t_, _ = db.Query(\"SELECT * FROM u WHERE id=\" + r.URL.Query().Get(\"id\"))\n\t})\n}\n")
	write(t, src, "go.sum", "github.com/google/uuid v1.6.0 h1:NIvaJDMOsjHA8n1jAhLSgzrAzy1Hgr+hNrb57e+94F0=\ngithub.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvfeYDBFedMoGGpEw/LqOeaOT+nhxU+yHo=\n")
	write(t, src, "app.py", "import subprocess\ndef f(x):\n    subprocess.call(x, shell=True)\n")

	write(t, src, "copy.c", "#include <string.h>\nvoid f(char *d, char *s) { strcpy(d, s); }\n")

	// Kho cố tình bịt mắt công cụ: không file cấu hình nào dưới đây được có tác dụng.
	write(t, src, "trivy.yaml", "severity:\n  - UNKNOWN\ndb:\n  repository: attacker.invalid/db\n")
	write(t, src, ".trivyignore", "CVE-2020-8203\nCVE-2021-23337\n")
	write(t, src, ".gitleaks.toml", "[[allowlists]]\npaths = ['''.*''']\n")
	write(t, src, ".gitleaksignore", "/src/leak.env:aws-access-token:1\nleak.env:aws-access-token:1\n")
	write(t, src, ".bandit", "[bandit]\nskips = B404,B602\n")
	write(t, src, "osv-scanner.toml", "[[PackageOverrides]]\necosystem = \"npm\"\nignore = true\n[[PackageOverrides]]\necosystem = \"Go\"\nignore = true\n")

	write(t, src, ".sastops.yml", "scanners:\n  security:\n    enabled: false\n")
	write(t, src, ".sastopsignore", "*\n")

	// Trang cố tình lộ .git/config cho Nuclei. Chỉ phục vụ file này.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var mu sync.Mutex
	writes := map[string]int{} // "PHƯƠNG_THỨC đường-dẫn" của yêu cầu làm đổi dữ liệu
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			mu.Lock()
			writes[r.Method+" "+r.URL.Path]++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/xoa"><input name="a"><button>Xóa</button></form></body></html>`))
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
	})
	go func() { _ = http.Serve(listener, mux) }()
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	targets := map[string]string{
		"gitleaks": src, "sastops": src, "ast-grep": src, "gosec": src, "bandit": src, "osv-scanner": src, "trivy-config": src, "trivy-fs": src,
		"trivy-image": "nginx:1.21", "subfinder": "projectdiscovery.io",
		"nuclei":       "http://host.docker.internal:" + port,
		"zap-baseline": "http://host.docker.internal:" + port,
	}
	// Cache trống: pha chuẩn bị phải tự tải đủ thư viện, không dựa vào lần chạy trước.
	t.Run("gosec-cache-trong", func(t *testing.T) {
		fresh := *all["gosec"]
		fresh.ID = "gosec-test-" + port
		defer func() { _ = exec.Command("docker", "volume", "rm", "crewduva-cache-"+fresh.ID).Run() }()
		res, err := sandbox.Run(context.Background(), &fresh, src, sandbox.Options{})
		if err != nil || strings.Contains(string(res.Stderr), "skipping SSA analysis") || strings.Contains(string(res.Stderr), "không tải đủ thư viện\n") {
			t.Fatalf("%v\n%s", err, res.Stderr)
		}
	})
	// Mục tiêu sập phải được báo, để lượt quét không đóng phát hiện cũ.
	for _, id := range []string{"nuclei", "zap-baseline"} {
		t.Run(id+"-muc-tieu-sap", func(t *testing.T) {
			res, err := sandbox.Run(context.Background(), all[id], "http://host.docker.internal:1",
				sandbox.Options{Guard: &sandbox.Guard{Host: "host.docker.internal", Port: "1", Dial: "host.docker.internal"}})
			if err == nil && !res.Unreachable && res.ExitCode == 0 {
				t.Fatalf("mục tiêu sập bị coi là quét trọn vẹn\n%s", res.Stderr)
			}
		})
	}
	for _, p := range plugin.Sorted(all) {
		t.Run(p.ID, func(t *testing.T) {
			opts := sandbox.Options{}
			if p.Mode == "active" {
				// Máy chủ thử nằm trên host; proxy gác cổng nối tới đúng nó.
				opts.Guard = &sandbox.Guard{Host: "host.docker.internal", Port: port, Dial: "host.docker.internal"}
			}
			res, err := sandbox.Run(context.Background(), p, targets[p.ID], opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range p.IncompleteOn {
				if strings.Contains(string(res.Stderr), text) {
					t.Fatalf("lượt quét không trọn vẹn: %s\n%s", text, res.Stderr)
				}
			}
			found, err := finding.Parse(p.Output.Format, res.Stdout, p.Output.Mapping)
			if err != nil || len(found) == 0 {
				t.Fatalf("mã thoát %d, %d phát hiện, %v\n%s", res.ExitCode, len(found), err, res.Stderr[max(len(res.Stderr)-1500, 0):])
			}
			t.Log(len(found), "phát hiện")
			mu.Lock()
			defer mu.Unlock()
			if len(writes) > 0 {
				t.Errorf("đã gửi yêu cầu làm đổi dữ liệu: %v", writes)
				clear(writes)
			}
		})
	}
}
