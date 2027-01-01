// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"bytes"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
)

const (
	snippetAround  = 5
	snippetWidth   = 300
	snippetMaxFile = 2 << 20
	mask           = "••••••"
)

// AttachSnippets chép vài dòng quanh vị trí lỗi vào phát hiện, vì mã của kho git
// bị xóa ngay sau khi quét. root là mã không tin cậy: os.Root không cho đường dẫn
// hay liên kết mềm đi ra ngoài. secrets: công cụ này báo khóa bị lộ.
func AttachSnippets(root string, found []Finding, secrets bool) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return
	}
	defer dir.Close()
	files := map[string][]string{}
	for i := range found {
		f := &found[i]
		if f.Line < 1 || f.Location == "" {
			continue
		}
		lines, ok := files[f.Location]
		if !ok {
			lines = readLines(dir, f.Location)
			files[f.Location] = lines
		}
		if f.Line > len(lines) {
			continue
		}
		from, to := max(f.Line-snippetAround, 1), min(f.Line+snippetAround, len(lines))
		out := make([]string, 0, to-from+1)
		for n := from; n <= to; n++ {
			line := lines[n-1]
			if secrets && n == f.Line {
				line = maskValues(line)
			}
			if len(line) > snippetWidth {
				line = strings.ToValidUTF8(line[:snippetWidth], "") + "…"
			}
			out = append(out, line)
		}
		f.Snippet, f.SnippetStart = Clean(strings.Join(out, "\n")), from
	}
}

// readLines đọc cả file rồi che khóa, để khối khóa riêng bắt đầu phía trên đoạn trích cũng bị che.
func readLines(dir *os.Root, name string) []string {
	info, err := dir.Stat(name)
	if err != nil {
		// SARIF ghi đường dẫn ở dạng URI.
		if decoded, e := url.PathUnescape(name); e == nil {
			name = decoded
			info, err = dir.Stat(name)
		}
	}
	// Chỉ file thường: mở một FIFO sẽ treo worker.
	if err != nil || !info.Mode().IsRegular() || info.Size() > snippetMaxFile {
		return nil
	}
	file, err := dir.OpenFile(name, os.O_RDONLY, fs.FileMode(0))
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, snippetMaxFile))
	if err != nil || bytes.IndexByte(data, 0) >= 0 {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	redact(path.Base(name), lines)
	return lines
}

const secretName = `(?i)[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?key|credential|authorization)[\w.-]*["']?\s*(?::=|=>|[:=])\s*`

var (
	// Chuỗi trong dấu nháy gán cho tên nghe như bí mật.
	quotedSecret = regexp.MustCompile(`(` + secretName + `["'\x60])[^"'\x60]+`)
	// File cấu hình viết giá trị không cần nháy.
	bareSecret = regexp.MustCompile(`(` + secretName + `)[^\s"'#]+`)
	envLine    = regexp.MustCompile(`^(\s*(?:export\s+)?[\w.-]+\s*=\s*).+`)
	knownToken = regexp.MustCompile(`AKIA[0-9A-Z]{16}|gh[pousr]_\w{20,}|github_pat_\w{20,}|sk-[\w-]{20,}|sk_(?:live|test)_\w{10,}|xox[abprs]-[\w-]{10,}|AIza[\w-]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}|glpat-[\w-]{16,}`)
	urlLogin   = regexp.MustCompile(`(://[^/\s:@"']*:)[^/\s@"']+@`)
	quoted     = regexp.MustCompile(`(["'\x60])([^"'\x60\s]{20,})`)
	anyQuoted  = regexp.MustCompile(`(["'\x60])[^"'\x60]+(["'\x60])`)
	assigned   = regexp.MustCompile(`([:=]\s*)[^\s"'\x60,;(){}]{4,}`)
	longWord   = regexp.MustCompile(`[\w+/=-]{16,}`)
)

func redact(base string, lines []string) {
	env := strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env")
	config := env
	switch path.Ext(base) {
	case ".yml", ".yaml", ".properties", ".ini", ".toml", ".conf", ".cfg", ".tfvars":
		config = true
	}
	inKey := false
	for i, line := range lines {
		if strings.Contains(line, "PRIVATE KEY-----") {
			inKey = strings.Contains(line, "BEGIN")
			if inKey && !strings.Contains(line, "END") {
				continue
			}
			inKey = false
			continue
		}
		switch {
		case inKey:
			line = mask
		case env:
			line = envLine.ReplaceAllString(line, "${1}"+mask)
		}
		line = quotedSecret.ReplaceAllString(line, "${1}"+mask)
		if config {
			line = bareSecret.ReplaceAllString(line, "${1}"+mask)
		}
		line = knownToken.ReplaceAllString(line, mask)
		line = urlLogin.ReplaceAllString(line, "${1}"+mask+"@")
		// Chuỗi dài không dấu cách, lẫn chữ và số: nhiều khả năng là khóa.
		line = quoted.ReplaceAllStringFunc(line, func(s string) string {
			if strings.ContainsAny(s, "0123456789") && !strings.ContainsAny(s, "/.:") {
				return s[:1] + mask
			}
			return s
		})
		lines[i] = line
	}
}

// maskValues che mọi thứ trông như giá trị trên dòng mà công cụ tìm khóa đã báo.
func maskValues(line string) string {
	line = anyQuoted.ReplaceAllString(line, "${1}"+mask+"${2}")
	line = assigned.ReplaceAllString(line, "${1}"+mask)
	return longWord.ReplaceAllStringFunc(line, func(s string) string {
		if strings.ContainsAny(s, "0123456789") {
			return mask
		}
		return s
	})
}
