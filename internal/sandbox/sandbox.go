// SPDX-License-Identifier: AGPL-3.0-only

// Package sandbox chạy một công cụ trong container dùng một lần.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/guard"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
)

const maxOutput = 32 << 20

// AllowPull cho phép Docker tự tải image plugin khi chưa có.
var AllowPull = false

type Result struct {
	Stdout, Stderr []byte
	ExitCode       int
	Unreachable    bool // proxy gác cổng không tới được máy đích ít nhất một lần
}

// Args dựng lệnh docker. Mọi giới hạn nằm ở đây để kiểm thử được.
func Args(p *plugin.Plugin, name, target string, opts Options) []string {
	user := p.User
	if user == "" {
		user = "65534:65534"
	}
	network := "none"
	if p.Network == "egress" {
		network = "bridge"
	}
	if opts.network != "" {
		network = opts.network
	}
	pull := "never"
	if AllowPull {
		pull = "missing"
	}
	args := []string{"run", "--rm", "--name", name, "--pull", pull, "--label", taskLabel + "=" + strconv.FormatInt(opts.Task, 10),
		"--network", network, "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "512",
		"--memory", "2g", "--cpus", "2", "--user", user,
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=1g"}
	if !p.WritableRoot {
		args = append(args, "--read-only")
	}
	// Công cụ tải cơ sở dữ liệu hàng GB: file tạm phải nằm trên volume, không nằm trong /tmp trên RAM.
	if p.Cache != "" {
		args = append(args, "--mount", "type=volume,src=crewduva-cache-"+p.ID+",dst="+p.Cache, "-e", "HOME="+p.Cache, "-e", "TMPDIR="+p.Cache)
	} else {
		args = append(args, "-e", "HOME=/tmp")
	}
	if p.Target == "source" {
		workdir := p.Workdir
		if workdir == "" {
			workdir = "/src"
		}
		args = append(args, "--mount", "type=bind,src="+target+",dst=/src,readonly", "--workdir", workdir)
		for _, name := range p.Mask {
			// Chỉ phủ khi file có thật: mount lên đường dẫn thiếu sẽ tạo nó trong mã của khách.
			if info, err := os.Lstat(filepath.Join(target, name)); err == nil && info.Mode().IsRegular() {
				args = append(args, "--mount", "type=bind,src=/dev/null,dst=/src/"+name+",readonly")
			}
		}
	}
	if p.Stdin != nil {
		args = append(args, "-i")
	}
	if g := opts.Guard; g != nil {
		// Tên mục tiêu trỏ tới địa chỉ không đi được: công cụ phải đi qua proxy.
		args = append(args, "--add-host", g.Host+":192.0.2.1")
	}
	if p.Guard == "public" {
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
			args = append(args, "-e", name+"=http://crewduva-guard:8080")
		}
	}
	if p.Entrypoint != "" {
		args = append(args, "--entrypoint", p.Entrypoint)
	}
	args = append(args, p.Image)
	for _, a := range p.Args {
		if a == "{target}" {
			a = target
		}
		args = append(args, a)
	}
	return args
}

// Options là phần thay đổi theo từng lần chạy.
type Options struct {
	Task   int64     // gắn nhãn container để dọn khi worker chết
	Stderr io.Writer // nhận stderr ngay khi công cụ ghi, để đọc tiến độ
	Guard  *Guard    // bắt buộc với plugin chủ động

	network string
}

// Guard: máy chủ duy nhất mà công cụ chủ động được tới, và IP đã kiểm của nó.
type Guard struct{ Host, Port, Dial string }

// GuardImage là image của chính Crewduva Scan, chạy lệnh "guard".
var GuardImage = "crewduva-scan:local"

// startGuard dựng mạng kín và proxy gác cổng; trả về tên mạng và hàm dọn.
func startGuard(ctx context.Context, g *Guard, name string, task int64) (string, func(), error) {
	// g == nil: chế độ chỉ cho ra địa chỉ công khai.
	network, proxy := name+"-net", name+"-guard"
	cleanup := func() {
		_ = exec.Command("docker", "rm", "-f", proxy).Run()
		_ = exec.Command("docker", "network", "rm", network).Run()
	}
	label := taskLabel + "=" + strconv.FormatInt(task, 10)
	docker := func(args ...string) error {
		if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("không dựng được proxy gác cổng (cần image %s): %s", GuardImage, bytes.TrimSpace(out))
		}
		return nil
	}
	policy := []string{"public"}
	if g != nil {
		ports := g.Port
		for _, extra := range []string{"80", "443"} {
			if extra != g.Port {
				ports += "," + extra
			}
		}
		policy = []string{g.Host, ports, g.Dial}
	}
	steps := [][]string{
		{"network", "create", "--internal", "--label", label, network},
		{"run", "-d", "--name", proxy, "--pull", "never", "--label", label, "--network", "bridge",
			"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "256m",
			"--user", "65534:65534", "--entrypoint", "/app/server", GuardImage, "guard"},
		{"network", "connect", "--alias", "crewduva-guard", network, proxy},
	}
	steps[1] = append(steps[1], policy...)
	for _, step := range steps {
		if err := docker(step...); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	for range 50 {
		if out, _ := exec.CommandContext(ctx, "docker", "logs", proxy).CombinedOutput(); bytes.Contains(out, []byte("guard ready")) {
			return network, cleanup, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	cleanup()
	return "", nil, errors.New("proxy gác cổng không khởi động")
}

const taskLabel = "crewduva.task"

// Remove xóa container còn sót của một tác vụ.
func Remove(task int64) {
	out, err := exec.Command("docker", "ps", "-aq", "--filter", "label="+taskLabel+"="+strconv.FormatInt(task, 10)).Output()
	if err != nil {
		return
	}
	for _, id := range strings.Fields(string(out)) {
		_ = exec.Command("docker", "rm", "-f", id).Run()
	}
	nets, err := exec.Command("docker", "network", "ls", "-q", "--filter", "label="+taskLabel+"="+strconv.FormatInt(task, 10)).Output()
	if err != nil {
		return
	}
	for _, id := range strings.Fields(string(nets)) {
		_ = exec.Command("docker", "network", "rm", id).Run()
	}
}

type capped struct {
	bytes.Buffer
	over bool
}

func (c *capped) Write(b []byte) (int, error) {
	if room := maxOutput - c.Len(); len(b) > room {
		c.over = true
		c.Buffer.Write(b[:max(room, 0)])
	} else {
		c.Buffer.Write(b)
	}
	return len(b), nil
}

// Run chạy plugin. Hết giờ hoặc bị hủy thì xóa hẳn container.
func Run(ctx context.Context, p *plugin.Plugin, target string, opts Options) (Result, error) {
	if p.Prepare != "" {
		first := *p
		first.Network, first.Entrypoint, first.Args = "egress", "sh", []string{"-c", p.Prepare}
		first.Prepare, first.Mode, first.Stdin, first.Guard = "", "passive", p.PrepareStdin, ""
		if !p.PrepareSource {
			first.Target = ""
		}
		res, err := run(ctx, &first, target, Options{Task: opts.Task})
		if err != nil {
			return res, err
		}
		if res.ExitCode != 0 {
			return res, fmt.Errorf("%s: chuẩn bị thất bại: %s", p.ID, tail(res.Stderr))
		}
		note := res.Stderr
		res, err = run(ctx, p, target, opts)
		// Cảnh báo ở pha chuẩn bị cũng tính cho lượt quét.
		res.Stderr = append(note, res.Stderr...)
		return res, err
	}
	return run(ctx, p, target, opts)
}

func tail(stderr []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	return strings.Join(lines[max(len(lines)-5, 0):], " | ")
}

func run(ctx context.Context, p *plugin.Plugin, target string, opts Options) (Result, error) {
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return Result{}, err
	}
	name := "crewduva-" + p.ID + "-" + hex.EncodeToString(id)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.Timeout)*time.Second)
	defer cancel()
	if p.Mode != "active" {
		opts.Guard = nil
	} else if opts.Guard == nil {
		return Result{}, fmt.Errorf("%s: công cụ chủ động phải chạy qua proxy gác cổng", p.ID)
	}
	if opts.Guard != nil || p.Guard == "public" {
		network, cleanup, err := startGuard(ctx, opts.Guard, name, opts.Task)
		if err != nil {
			return Result{}, err
		}
		defer cleanup()
		opts.network = network
	}
	var stdout, stderr capped
	cmd := exec.CommandContext(ctx, "docker", Args(p, name, target, opts)...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if p.Stdin != nil {
		cmd.Stdin = bytes.NewReader(p.Stdin)
	}
	if opts.Stderr != nil {
		cmd.Stderr = io.MultiWriter(&stderr, opts.Stderr)
	}
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if opts.Guard != nil {
		logs, logErr := exec.Command("docker", "logs", name+"-guard").CombinedOutput()
		res.Unreachable = logErr != nil || bytes.Contains(logs, []byte(guard.UpstreamFailed))
	}
	if ctx.Err() != nil {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		return res, fmt.Errorf("%s: quá thời gian hoặc bị hủy: %w", p.ID, ctx.Err())
	}
	if stdout.over {
		return res, fmt.Errorf("%s: kết quả lớn hơn %d MB", p.ID, maxOutput>>20)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.ExitCode = exit.ExitCode()
		return res, nil
	}
	return res, err
}
