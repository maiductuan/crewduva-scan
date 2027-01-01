// SPDX-License-Identifier: AGPL-3.0-only

//go:build docker

// Chạy container thật: go test -tags docker ./internal/sandbox
package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/plugin"
)

const image = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8"

func TestIsolation(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("noi-dung"), 0o644)
	p := &plugin.Plugin{ID: "probe", Target: "source", Image: image, Network: "none", Timeout: 120, Args: []string{"bash", "-c",
		`id -u; cat a.txt; echo; touch /src/x 2>/dev/null && echo GHI-SRC; touch /x 2>/dev/null && echo GHI-ROOT; ` +
			`(exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null && echo CO-MANG; grep CapEff /proc/self/status; echo xong`}}
	res, err := Run(context.Background(), p, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	for _, want := range []string{"65534", "noi-dung", "0000000000000000", "xong"} {
		if !strings.Contains(out, want) {
			t.Errorf("thiếu %q: %s %s", want, out, res.Stderr)
		}
	}
	for _, bad := range []string{"GHI-", "CO-MANG"} {
		if strings.Contains(out, bad) {
			t.Errorf("sandbox hở: %s", out)
		}
	}
}

func TestTimeoutRemovesContainer(t *testing.T) {
	p := &plugin.Plugin{ID: "slow", Target: "image", Image: image, Network: "none", Timeout: 5, Args: []string{"sleep", "60"}}
	if _, err := Run(context.Background(), p, "x", Options{}); err == nil {
		t.Fatal("phải hết giờ")
	}
}

// Hủy phải xóa hẳn container, không chỉ giết lệnh docker.
func TestCancelRemovesContainer(t *testing.T) {
	p := &plugin.Plugin{ID: "cancel", Target: "image", Image: image, Network: "none", Timeout: 120, Args: []string{"sleep", "90"}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(3*time.Second, cancel)
	start := time.Now()
	if _, err := Run(ctx, p, "x", Options{Task: 987654}); err == nil || time.Since(start) > 30*time.Second {
		t.Fatal("phải dừng sớm", err)
	}
	out, err := exec.Command("docker", "ps", "-aq", "--filter", "label=crewduva.task=987654").Output()
	if err != nil || len(out) != 0 {
		t.Fatalf("container còn sót: %s %v", out, err)
	}
}
