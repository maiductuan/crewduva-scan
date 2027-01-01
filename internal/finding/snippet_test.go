// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnippets(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write := func(dir, name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Giá trị giả, ghép lúc chạy để công cụ tìm khóa không báo chính file test.
	fake := "Zq9" + strings.Repeat("x7", 12)
	write(root, "app.js", "l1\nl2\nl3\nl4\nl5\nl6\nconst password = \""+fake+"\";\nconst name = req.body.password;\neval(x)\nl10\n")
	write(root, ".env", "DB_HOST=db.local\nDB_PASSWORD="+fake+"\n")
	write(root, "c.yml", "url: postgres://u:"+fake+"@db/x\napi_key: "+fake+"\n")
	write(root, "k.pem", "-----BEGIN RSA PRIVATE KEY-----\n"+fake+"\n"+fake+"\n-----END RSA PRIVATE KEY-----\n")
	write(root, "one line.txt", "send("+fake+")\n")
	write(outside, "passwd", "ngoai-goc\n")
	if err := os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	at := func(file string, line int) Finding { return Finding{Location: file, Line: line} }
	found := []Finding{at("app.js", 9), at(".env", 2), at("c.yml", 1), at("k.pem", 3), at("link", 1), at("../"+filepath.Base(outside)+"/passwd", 1), at("app.js", 99), at("app.js", 0)}
	AttachSnippets(root, found, false)
	if f := found[0]; f.SnippetStart != 4 || !strings.Contains(f.Snippet, "eval(x)") || !strings.Contains(f.Snippet, "req.body.password") {
		t.Fatalf("đoạn mã sai: %d %q", f.SnippetStart, f.Snippet)
	}
	for _, f := range found[:4] {
		if f.Snippet == "" || strings.Contains(f.Snippet, fake) {
			t.Fatalf("%s: khóa chưa được che hoặc thiếu đoạn mã: %q", f.Location, f.Snippet)
		}
	}
	for _, f := range found[4:] {
		if f.Snippet != "" {
			t.Fatalf("%s:%d không được có đoạn mã: %q", f.Location, f.Line, f.Snippet)
		}
	}
	// Công cụ tìm khóa: dòng bị báo được che cả khi tên không gợi ý gì.
	secrets := []Finding{at("one%20line.txt", 1)}
	AttachSnippets(root, secrets, true)
	if secrets[0].Snippet == "" || strings.Contains(secrets[0].Snippet, fake) {
		t.Fatalf("dòng khóa: %q", secrets[0].Snippet)
	}
}
