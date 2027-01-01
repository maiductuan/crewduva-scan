// SPDX-License-Identifier: AGPL-3.0-only

// Package target kiểm tra mục tiêu trước khi đưa cho công cụ quét.
package target

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	imageRe  = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9./_:@-]{0,254}$`)
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Dải không phải internet công cộng mà netip không tự phân loại.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func checkHost(ctx context.Context, host string, resolve Resolver) error {
	if !domainRe.MatchString(host) {
		return fmt.Errorf("tên miền không hợp lệ: %q", host)
	}
	addrs, err := resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("không phân giải được %s", host)
	}
	for _, a := range addrs {
		if !public(a) {
			return fmt.Errorf("%s trỏ tới địa chỉ không công khai %s", host, a)
		}
	}
	return nil
}

// Check trả về mục tiêu đã chuẩn hóa. Giá trị bắt đầu bằng "-" luôn bị từ chối
// để không thể biến thành cờ dòng lệnh của công cụ.
func Check(ctx context.Context, kind, value string, resolve Resolver) (string, error) {
	if value == "" || strings.HasPrefix(value, "-") {
		return "", fmt.Errorf("mục tiêu không hợp lệ: %q", value)
	}
	switch kind {
	case "source":
		abs, err := filepath.Abs(value)
		if err != nil {
			return "", err
		}
		if abs, err = filepath.EvalSymlinks(abs); err != nil {
			return "", err
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("%s không phải thư mục", value)
		}
		// Dấu phẩy và hai chấm làm đổi nghĩa khai báo mount của Docker.
		if abs == "/" || strings.ContainsAny(abs, ",:\n") {
			return "", fmt.Errorf("không cho quét thư mục %q", abs)
		}
		return abs, nil
	case "image":
		if !imageRe.MatchString(value) {
			return "", fmt.Errorf("tên image không hợp lệ: %q", value)
		}
		// Phần đầu có dấu chấm hoặc cổng là máy chủ registry: phải công khai.
		if first, _, found := strings.Cut(value, "/"); found && (strings.ContainsAny(first, ".:") || first == "localhost") {
			host, _, _ := strings.Cut(first, ":")
			if err := checkHost(ctx, strings.ToLower(host), resolve); err != nil {
				return "", fmt.Errorf("registry không được phép: %w", err)
			}
		}
		return value, nil
	case "domain":
		host := strings.ToLower(strings.TrimSuffix(value, "."))
		return host, checkHost(ctx, host, resolve)
	case "url":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return "", fmt.Errorf("URL không hợp lệ: %q", value)
		}
		return u.String(), checkHost(ctx, strings.ToLower(u.Hostname()), resolve)
	}
	return "", fmt.Errorf("loại mục tiêu không hỗ trợ: %q", kind)
}

// PublicAddress kiểm một địa chỉ "ip:cổng" đã phân giải, dùng ngay lúc kết nối.
func PublicAddress(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	return err == nil && public(ap.Addr())
}

// Pin phân giải một tên và trả về đúng một địa chỉ công khai để ghim, ưu tiên IPv4.
func Pin(ctx context.Context, host string, resolve Resolver) (string, error) {
	addrs, err := resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("không phân giải được %s", host)
	}
	pinned := addrs[0]
	for _, a := range addrs {
		if !public(a) {
			return "", fmt.Errorf("%s trỏ tới địa chỉ không công khai %s", host, a)
		}
		if a.Unmap().Is4() && !pinned.Unmap().Is4() {
			pinned = a
		}
	}
	return pinned.Unmap().String(), nil
}
