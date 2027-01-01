// SPDX-License-Identifier: AGPL-3.0-only

package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/target"
)

func load(t *testing.T) map[string]*plugin.Plugin {
	t.Helper()
	all, err := plugin.Load("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestActiveNeedsAuthorization(t *testing.T) {
	e := Engine{Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
		t.Fatal("không được chạy công cụ")
		return sandbox.Result{}, nil
	}}
	if _, err := e.Scan(context.Background(), load(t)["nuclei"], "https://a.example.com", false, sandbox.Options{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatal(err)
	}
}

func TestUnknownExitCodeIsError(t *testing.T) {
	e := Engine{Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
		return sandbox.Result{ExitCode: 2, Stdout: []byte(`{"version":"2.1.0","runs":[{}]}`), Stderr: []byte("hỏng")}, nil
	}}
	if _, err := e.Scan(context.Background(), load(t)["gitleaks"], t.TempDir(), false, sandbox.Options{}); err == nil {
		t.Fatal("phải lỗi")
	}
}

func TestContainerPathsAndDefaultSeverity(t *testing.T) {
	e := Engine{Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
		return sandbox.Result{ExitCode: 1, Stdout: []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"k","message":{"text":"t"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///src/a/b.env"}}}]}]}]}`)}, nil
	}}
	got, err := e.Scan(context.Background(), load(t)["gitleaks"], t.TempDir(), false, sandbox.Options{})
	if err != nil || len(got) != 1 || got[0].Location != "a/b.env" || got[0].Severity != "high" {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestIncompleteRunIsError(t *testing.T) {
	e := Engine{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	},
		Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
			return sandbox.Result{Stderr: []byte("[INF] Skipped x from target list as found unresponsive permanently")}, nil
		}}
	if _, err := e.Scan(context.Background(), load(t)["nuclei"], "https://a.example.com", true, sandbox.Options{}); !errors.Is(err, ErrIncomplete) {
		t.Fatal("phải báo chưa trọn vẹn", err)
	}
}

func TestSandboxArgs(t *testing.T) {
	all := load(t)
	args := strings.Join(sandbox.Args(all["gitleaks"], "n", "/work/x", sandbox.Options{}), " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "--user 65534:65534", "src=/work/x,dst=/src,readonly"} {
		if !strings.Contains(args, want) {
			t.Errorf("thiếu %q trong %s", want, args)
		}
	}
	// Mục tiêu chỉ là một phần tử, không đi qua shell.
	if !slices.Contains(sandbox.Args(all["trivy-image"], "n", "nginx:1;id", sandbox.Options{}), "nginx:1;id") {
		t.Error("mục tiêu bị tách")
	}
	for _, p := range all {
		if joined := strings.Join(sandbox.Args(p, "n", "t", sandbox.Options{}), " "); strings.Contains(joined, "docker.sock") || strings.Contains(joined, "--privileged") {
			t.Errorf("%s: sandbox hở", p.ID)
		}
	}
}

func TestActiveScanPinsTheCheckedAddress(t *testing.T) {
	var got *sandbox.Guard
	e := Engine{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("93.184.216.34")}, nil
		},
		Run: func(_ context.Context, _ *plugin.Plugin, _ string, o sandbox.Options) (sandbox.Result, error) {
			got = o.Guard
			return sandbox.Result{}, nil
		},
	}
	_, _ = e.Scan(context.Background(), load(t)["nuclei"], "http://App.Example.com:8080/x", true, sandbox.Options{})
	if got == nil || *got != (sandbox.Guard{Host: "app.example.com", Port: "8080", Dial: "93.184.216.34"}) {
		t.Fatalf("%+v", got)
	}
}

func TestImageFromPrivateRegistryRejected(t *testing.T) {
	private := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	for _, image := range []string{"registry.internal.example:5000/x", "10.0.0.5:8080/x", "localhost/x", "169.254.169.254/latest:x"} {
		if _, err := target.Check(context.Background(), "image", image, private); err == nil {
			t.Error("phải từ chối", image)
		}
	}
	if _, err := target.Check(context.Background(), "image", "library/nginx:1.29", private); err != nil {
		t.Error(err)
	}
}

func TestTargetDownKeepsOldFindings(t *testing.T) {
	status := http.StatusServiceUnavailable
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer origin.Close()
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	g := sandbox.Guard{Host: "app.example.com", Port: port, Dial: "127.0.0.1"}
	address := "http://app.example.com:" + port
	if err := probe(context.Background(), address, g); err == nil {
		t.Fatal("503 phải bị coi là không phục vụ")
	}
	status = http.StatusNotFound
	if err := probe(context.Background(), address, g); err != nil {
		t.Fatal(err)
	}

	e := Engine{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
			return sandbox.Result{}, nil
		},
		Probe: func(context.Context, string, sandbox.Guard) error { return errors.New("HTTP 503") },
	}
	if _, err := e.Scan(context.Background(), load(t)["nuclei"], "http://app.example.com", true, sandbox.Options{}); !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
}
