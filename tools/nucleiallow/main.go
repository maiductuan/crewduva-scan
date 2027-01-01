// SPDX-License-Identifier: AGPL-3.0-only

// Lệnh nucleiallow sinh danh sách mẫu Nuclei được phép chạy: mã băm của những
// mẫu chỉ đọc đúng máy chủ mục tiêu. Mẫu không có trong danh sách (kể cả mẫu
// mới hay mẫu vừa bị sửa ở thượng nguồn) không bao giờ được chạy.
//
//	go run ./tools/nucleiallow <thư-mục>/http > plugins/nuclei-allow.txt
package main

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	safeMethods = []string{"GET", "HEAD", "OPTIONS"}
	safeHeaders = []string{"accept", "accept-language", "accept-encoding", "user-agent", "cache-control", "range"}
	badTags     = []string{"token", "tokens", "proxy", "ssrf", "metadata", "cloud-metadata", "intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "default-login", "oast", "oob", "rce", "sqli", "lfi", "xss", "injection", "creds-stuffing", "bypass", "auth-bypass", "unauth-bypass", "traversal"}
	topKeys     = []string{"id", "info", "http"}
	blockKeys   = []string{"method", "path", "raw", "headers", "matchers", "matchers-condition", "extractors", "stop-at-first-match", "cookie-reuse", "disable-cookie", "req-condition", "max-size", "host-redirects", "redirects", "max-redirects"}
	// Những chuỗi cho thấy mẫu nhắm tới nơi khác hoặc leo thang thay vì phát hiện.
	badText = []string{"://", "169.254", "metadata", "localhost", "127.0.0.1", "interactsh", "username=", "password=", "__login", "..", "%2e", "%25", "%2f", "%5c", "%00", "%0a", "%0d", "%09", "%23", ";", "\\"}
	// Có ở bất kỳ đâu trong mẫu là loại: vượt kiểm soát truy cập hoặc lấy dữ liệu người dùng.
	badAnywhere = []string{"bypass", "rep:password", "querybuilder", "/etc/passwd", "/etc/shadow", "password hash", "password-hash", "p.limit=-1", "user dump", "dumps user"}
	requestLine = regexp.MustCompile(`^(GET|HEAD|OPTIONS) (/[^ ]*) HTTP/1\.[01]$`)
)

// safePath: phần sau {{BaseURL}} chỉ được là đường dẫn trên chính máy chủ đó.
func safePath(p string) bool {
	rest, ok := strings.CutPrefix(p, "{{BaseURL}}")
	if !ok {
		rest, ok = strings.CutPrefix(p, "{{RootURL}}")
	}
	return ok && (rest == "" || rest[0] == '/' || rest[0] == '?') && safeText(rest)
}

func safeText(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(s, "{{") {
		return false
	}
	return !slices.ContainsFunc(badText, func(bad string) bool { return strings.Contains(lower, bad) })
}

func safeHeader(name, value string) bool {
	return slices.Contains(safeHeaders, strings.ToLower(name)) && safeText(value)
}

func safeRaw(raw string) bool {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(raw, "\r\n", "\n"), "\n"), "\n")
	m := requestLine.FindStringSubmatch(lines[0])
	if m == nil || !safeText(m[2]) {
		return false
	}
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if found && strings.EqualFold(name, "Host") && value == "{{Hostname}}" {
			continue
		}
		if !found || !safeHeader(name, value) {
			return false
		}
	}
	return true
}

func strs(v any) ([]string, bool) {
	list, ok := v.([]any)
	var out []string
	for _, item := range list {
		s, isString := item.(string)
		ok = ok && isString
		out = append(out, s)
	}
	return out, ok
}

func safe(data []byte) bool {
	text := strings.ToLower(string(data))
	if slices.ContainsFunc(badAnywhere, func(bad string) bool { return strings.Contains(text, bad) }) {
		return false
	}
	var doc map[string]any
	if yaml.Unmarshal(data, &doc) != nil {
		return false
	}
	for key := range doc {
		if !slices.Contains(topKeys, key) {
			return false
		}
	}
	// Phát hiện lỗ hổng không cần kéo danh sách người dùng, mật khẩu hay nhật ký về.
	id, _ := doc["id"].(string)
	if slices.ContainsFunc([]string{"users", "password", "log-export"}, func(bad string) bool { return strings.Contains(id, bad) }) {
		return false
	}
	info, _ := doc["info"].(map[string]any)
	tags, _ := info["tags"].(string)
	for _, tag := range strings.Split(tags, ",") {
		if slices.Contains(badTags, strings.ToLower(strings.TrimSpace(tag))) {
			return false
		}
	}
	blocks, ok := doc["http"].([]any)
	if !ok || len(blocks) == 0 {
		return false
	}
	for _, b := range blocks {
		block, ok := b.(map[string]any)
		if !ok {
			return false
		}
		for key := range block {
			if !slices.Contains(blockKeys, key) {
				return false
			}
		}
		raw, hasRaw := block["raw"]
		path, hasPath := block["path"]
		switch {
		case hasRaw && !hasPath && block["method"] == nil:
			list, ok := strs(raw)
			if !ok || len(list) == 0 || slices.ContainsFunc(list, func(r string) bool { return !safeRaw(r) }) {
				return false
			}
		case hasPath && !hasRaw:
			method, _ := block["method"].(string)
			list, ok := strs(path)
			if !slices.Contains(safeMethods, method) || !ok || len(list) == 0 || slices.ContainsFunc(list, func(p string) bool { return !safePath(p) }) {
				return false
			}
		default:
			return false
		}
		if headers, present := block["headers"]; present {
			m, ok := headers.(map[string]any)
			if !ok {
				return false
			}
			for name, value := range m {
				if v, ok := value.(string); !ok || !safeHeader(name, v) {
					return false
				}
			}
		}
	}
	return true
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "dùng: nucleiallow <thư mục templates/http>")
		os.Exit(2)
	}
	var hashes []string
	total := 0
	for _, dir := range []string{"exposures", "misconfiguration"} {
		err := filepath.WalkDir(filepath.Join(os.Args[1], dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
				return err
			}
			data, err := os.ReadFile(path)
			total++
			if err == nil && safe(data) {
				hashes = append(hashes, fmt.Sprintf("%x", sha256.Sum256(data)))
			}
			return err
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	sort.Strings(hashes)
	fmt.Println(strings.Join(slices.Compact(hashes), "\n"))
	fmt.Fprintf(os.Stderr, "được phép %d/%d mẫu\n", len(hashes), total)
}
