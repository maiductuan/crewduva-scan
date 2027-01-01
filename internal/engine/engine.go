// SPDX-License-Identifier: AGPL-3.0-only

// Package engine ghép kiểm mục tiêu, sandbox và chuẩn hóa thành một lượt quét.
package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/finding"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/target"
)

// ErrIncomplete: công cụ chạy xong nhưng bỏ sót một phần mục tiêu.
var ErrIncomplete = errors.New("kết quả chưa trọn vẹn: mã không biên dịch được, thiếu thư viện, hoặc mục tiêu ngắt kết nối. Phát hiện cũ được giữ nguyên")

// skipped: công cụ chạy tốt nhưng không đọc được vài file; vẫn là lượt chưa trọn vẹn.
type skipped struct{ cause error }

func (e skipped) Error() string {
	return "Chưa trọn vẹn: " + e.cause.Error() + ". Các file khác đã quét đủ; phát hiện cũ được giữ nguyên"
}
func (e skipped) Is(target error) bool { return target == ErrIncomplete }

var ErrNotAuthorized = errors.New("quét chủ động cần xác nhận được phép với mục tiêu này")

type Runner func(ctx context.Context, p *plugin.Plugin, target string, opts sandbox.Options) (sandbox.Result, error)

type Engine struct {
	Run     Runner
	Resolve target.Resolver
	// Probe hỏi mục tiêu còn phục vụ không, trước và sau lượt quét chủ động.
	Probe func(ctx context.Context, address string, g sandbox.Guard) error
}

func New() Engine { return Engine{Run: sandbox.Run, Resolve: target.Resolve, Probe: probe} }

// probe gửi một GET tới đúng địa chỉ đã ghim, không theo chuyển hướng.
func probe(ctx context.Context, address string, g sandbox.Guard) error {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, hostport string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(hostport)
				if err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(g.Dial, port))
			},
			// Chỉ hỏi còn sống không, không gửi gì bí mật; công cụ quét cũng nhận
			// chứng chỉ lỗi vì đó là thứ cần quét.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("không kết nối được")
	}
	res.Body.Close()
	if res.StatusCode >= 500 {
		return fmt.Errorf("trả về HTTP %d", res.StatusCode)
	}
	return nil
}

// guard ghim mục tiêu vào một IP; proxy chỉ nối tới đó.
func (e Engine) guard(ctx context.Context, kind, value string) (*sandbox.Guard, error) {
	g := &sandbox.Guard{Host: value, Port: "443"}
	if kind == "url" {
		u, err := url.Parse(value)
		if err != nil {
			return nil, err
		}
		g.Host = strings.ToLower(u.Hostname())
		switch {
		case u.Port() != "":
			g.Port = u.Port()
		case u.Scheme == "http":
			g.Port = "80"
		}
	}
	var err error
	g.Dial, err = target.Pin(ctx, g.Host, e.Resolve)
	return g, err
}

func (e Engine) Scan(ctx context.Context, p *plugin.Plugin, value string, authorized bool, opts sandbox.Options) ([]finding.Finding, error) {
	if p.Mode == "active" && !authorized {
		return nil, ErrNotAuthorized
	}
	checked, err := target.Check(ctx, p.Target, value, e.Resolve)
	if err != nil {
		return nil, err
	}
	if p.Mode == "active" {
		if opts.Guard, err = e.guard(ctx, p.Target, checked); err != nil {
			return nil, err
		}
	}
	// Mục tiêu sập hay đang bảo trì (5xx) thì "không thấy lỗi" không có nghĩa là đã sửa.
	down := func() error {
		if opts.Guard == nil || e.Probe == nil {
			return nil
		}
		address := checked
		if p.Target == "domain" {
			address = "https://" + checked
		}
		return e.Probe(ctx, address, *opts.Guard)
	}
	before := down()
	res, err := e.Run(ctx, p, checked, opts)
	if err != nil {
		return nil, err
	}
	after := down()
	// 125: Docker không khởi động được container, công cụ chưa hề chạy.
	if res.ExitCode == 125 {
		return nil, fmt.Errorf("%s: không khởi động được. Kiểm tra Docker và image của công cụ đã được tải về máy quét chưa", p.ID)
	}
	// Mã thoát lạ luôn là lỗi, để công cụ chết giữa chừng không thành "sạch".
	if res.ExitCode != 0 && !slices.Contains(p.OKExit, res.ExitCode) {
		lines := strings.Split(strings.TrimSpace(string(res.Stderr)), "\n")
		return nil, fmt.Errorf("%s thoát mã %d: %s", p.ID, res.ExitCode, strings.Join(lines[max(len(lines)-5, 0):], " | "))
	}
	found, err := finding.Parse(p.Output.Format, res.Stdout, p.Output.Mapping)
	var partial error
	if errors.Is(err, finding.ErrPartial) {
		partial, err = err, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.ID, err)
	}
	for i := range found {
		found[i].Location = strings.TrimPrefix(strings.TrimPrefix(found[i].Location, "file://"), "/src/")
	}
	found = finding.Normalize(p.ID, found)
	// Lượt dở dang vẫn trả phát hiện, kèm ErrIncomplete để không đóng cái cũ.
	if err := errors.Join(before, after); err != nil {
		return found, fmt.Errorf("%w (mục tiêu không phục vụ bình thường: %v)", ErrIncomplete, err)
	}
	if partial != nil {
		return found, skipped{partial}
	}
	if res.Unreachable {
		return found, fmt.Errorf("%w (có lúc không tới được mục tiêu)", ErrIncomplete)
	}
	for _, text := range p.IncompleteOn {
		if bytes.Contains(res.Stderr, []byte(text)) {
			return found, fmt.Errorf("%w (%s)", ErrIncomplete, text)
		}
	}
	return found, nil
}
