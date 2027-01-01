// SPDX-License-Identifier: AGPL-3.0-only

package i18n

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"unicode"
)

func vietnamese(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII && unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func TestEnglish(t *testing.T) {
	for in, want := range map[string]string{
		"cần đăng nhập": "sign in required",
		"máy chủ git trả 429. Kiểm tra URL, nhánh và khóa đọc": "the git server returned 429. Check the URL, branch and read token",
		"Chưa trọn vẹn: công cụ không đọc được 1 file vì lỗi cú pháp trong mã: a.py. Các file khác đã quét đủ; phát hiện cũ được giữ nguyên": "Incomplete: the tool could not read 1 file(s) because of syntax errors in the code: a.py. All other files were scanned; earlier findings are kept",
	} {
		if got := English(in); got != want {
			t.Errorf("%q → %q, muốn %q", in, got, want)
		}
	}
	// Mọi plugin đi kèm phải có bản tiếng Anh.
	files, _ := filepath.Glob("../../plugins/*.json")
	for _, f := range files {
		var p struct{ Name string }
		data, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(data, &p) != nil {
			t.Fatal(f, err)
		}
		if vietnamese(English(p.Name)) {
			t.Error("chưa dịch", f, p.Name)
		}
	}
}

func TestLang(t *testing.T) {
	for header, want := range map[[2]string]string{{"", ""}: "en", {"", "vi-VN,en"}: "vi", {"en", "vi"}: "en", {"vi", ""}: "vi"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Lang", header[0])
		r.Header.Set("Accept-Language", header[1])
		if got := Lang(r); got != want {
			t.Error(header, got)
		}
	}
}
