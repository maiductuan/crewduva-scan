// SPDX-License-Identifier: AGPL-3.0-only

// Package repo tải mã nguồn của một kho qua API tải bản nén của GitHub, GitLab
// hoặc Gitea/Forgejo. Không chạy git, không chạy bất cứ thứ gì trong kho.
package repo

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/target"
)

const (
	maxArchive  = 200 << 20
	maxUnpacked = 1 << 30
	maxFiles    = 50_000
)

type Fetcher struct {
	// AllowPrivate: máy chủ git nội bộ mà người vận hành cho phép (tên máy).
	AllowPrivate []string
	// Client thay được trong kiểm thử.
	Client *http.Client
	// Khoảng chờ giữa các lần thử lại khi bị giới hạn; nil là mặc định.
	Backoff []time.Duration
}

// Source mô tả một kho: URL https://may-chu/nhom/kho, nhánh và khóa đọc.
type Source struct{ URL, Provider, Ref, Token string }

// Detect kiểm URL và đoán nhà cung cấp.
func Detect(raw, provider string) (clean, detected string, err error) {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("cần URL dạng https://may-chu/nhom/kho, không kèm mật khẩu")
	}
	u.Path = strings.TrimSuffix(u.Path, ".git")
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || slices.Contains(parts, "..") || slices.Contains(parts, ".") || slices.Contains(parts, "") {
		return "", "", errors.New("URL thiếu nhóm hoặc tên kho")
	}
	if provider == "" {
		switch {
		case u.Host == "github.com":
			provider = "github"
		case strings.Contains(u.Host, "gitlab"):
			provider = "gitlab"
		default:
			provider = "gitea"
		}
	}
	if provider != "github" && provider != "gitlab" && provider != "gitea" {
		return "", "", errors.New("chỉ hỗ trợ github, gitlab, gitea")
	}
	return u.String(), provider, nil
}

func (s Source) request(ctx context.Context) (*http.Request, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	project := strings.Trim(u.Path, "/")
	ref := s.Ref
	var address string
	header := http.Header{}
	switch s.Provider {
	case "github":
		api := "https://api.github.com"
		if u.Host != "github.com" {
			api = "https://" + u.Host + "/api/v3"
		}
		address = api + "/repos/" + project + "/zipball"
		if ref != "" {
			address += "/" + url.PathEscape(ref)
		}
		if s.Token != "" {
			header.Set("Authorization", "Bearer "+s.Token)
		}
	case "gitlab":
		address = "https://" + u.Host + "/api/v4/projects/" + url.PathEscape(project) + "/repository/archive.zip"
		if ref != "" {
			address += "?sha=" + url.QueryEscape(ref)
		}
		if s.Token != "" {
			header.Set("PRIVATE-TOKEN", s.Token)
		}
	default:
		if ref == "" {
			ref = "HEAD"
		}
		address = "https://" + u.Host + "/api/v1/repos/" + project + "/archive/" + url.PathEscape(ref) + ".zip"
		if s.Token != "" {
			header.Set("Authorization", "token "+s.Token)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	header.Set("User-Agent", "crewduva")
	req.Header = header
	return req, nil
}

// Kiểm địa chỉ ngay lúc kết nối, nên đổi DNS giữa chừng (rebinding) cũng không lọt.
func (f Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	guarded := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if !target.PublicAddress(address) {
			return errors.New("máy chủ git trỏ tới địa chỉ không công khai")
		}
		return nil
	}}
	plain := &net.Dialer{Timeout: 15 * time.Second}
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{
		// Không dùng proxy môi trường: proxy sẽ vượt qua bước kiểm địa chỉ.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if slices.Contains(f.AllowPrivate, host) {
				return plain.DialContext(ctx, network, address)
			}
			return guarded.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout: 15 * time.Second,
	}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("chuyển hướng không an toàn")
		}
		// Go giữ header tùy chỉnh khi chuyển máy chủ; khóa không được đi theo.
		if req.URL.Host != via[0].URL.Host {
			req.Header.Del("PRIVATE-TOKEN")
			req.Header.Del("Authorization")
		}
		return nil
	}}
}

// Fetch tải kho và giải nén vào dest (thư mục đã có, đang trống).
func (f Fetcher) Fetch(ctx context.Context, s Source, dest string) error {
	req, err := s.request(ctx)
	if err != nil {
		return err
	}
	res, err := f.do(req)
	if err != nil {
		return fmt.Errorf("không tải được kho: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("máy chủ git trả %d. Kiểm tra URL, nhánh và khóa đọc", res.StatusCode)
	}
	file, err := os.CreateTemp("", "crewduva-repo-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	n, err := io.Copy(file, io.LimitReader(res.Body, maxArchive+1))
	if err != nil {
		return fmt.Errorf("tải dở: %w", err)
	}
	if n > maxArchive {
		return fmt.Errorf("kho nén lớn hơn %d MB", maxArchive>>20)
	}
	archive, err := zip.NewReader(file, n)
	if err != nil {
		return errors.New("máy chủ git không trả về file zip")
	}
	return extract(archive, dest)
}

// extract bỏ thư mục gốc mà các máy chủ git bọc ngoài, bỏ qua liên kết mềm.
func extract(archive *zip.Reader, dest string) error {
	if len(archive.File) > maxFiles {
		return errors.New("kho có quá nhiều file")
	}
	var total int64
	for _, f := range archive.File {
		_, name, found := strings.Cut(f.Name, "/")
		if !found || name == "" || !f.Mode().IsRegular() {
			continue
		}
		local := filepath.FromSlash(path.Clean(name))
		if !filepath.IsLocal(local) || strings.Contains(name, `\`) {
			return errors.New("kho chứa đường dẫn không an toàn")
		}
		full := filepath.Join(dest, local)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			in.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(in, maxUnpacked-total+1))
		in.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if total += n; total > maxUnpacked {
			return errors.New("giải nén ra quá lớn")
		}
	}
	return nil
}
