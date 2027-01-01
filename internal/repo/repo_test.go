// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

type fake func(*http.Request) *http.Response

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func archive(names ...string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, n := range names {
		f, _ := w.Create(n)
		_, _ = f.Write([]byte("x"))
	}
	_ = w.Close()
	return b.Bytes()
}

func TestDetect(t *testing.T) {
	for _, bad := range []string{"http://github.com/a/b", "https://u:p@github.com/a/b", "https://github.com/a", "ssh://git@x/a/b", "file:///etc", "https://github.com/a/../b"} {
		if _, _, err := Detect(bad, ""); err == nil {
			t.Errorf("phải từ chối %s", bad)
		}
	}
	clean, provider, err := Detect("https://github.com/o/r.git/", "")
	if err != nil || clean != "https://github.com/o/r" || provider != "github" {
		t.Fatal(clean, provider, err)
	}
}

func TestFetch(t *testing.T) {
	var got *http.Request
	body := archive("o-r-abc/main.go", "o-r-abc/dir/a.txt")
	f := Fetcher{Client: &http.Client{Transport: fake(func(r *http.Request) *http.Response {
		got = r
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}
	})}}
	dir := t.TempDir()
	if err := f.Fetch(context.Background(), Source{"https://github.com/o/r", "github", "main", "tok"}, dir); err != nil {
		t.Fatal(err)
	}
	if got.URL.String() != "https://api.github.com/repos/o/r/zipball/main" || got.Header.Get("Authorization") != "Bearer tok" {
		t.Fatal(got.URL, got.Header)
	}
	if _, err := os.Stat(filepath.Join(dir, "dir", "a.txt")); err != nil {
		t.Fatal(err)
	}
	body = archive("root/../../thoat.txt")
	if err := f.Fetch(context.Background(), Source{"https://gitlab.com/o/r", "gitlab", "", ""}, t.TempDir()); err == nil {
		t.Fatal("phải từ chối đường dẫn thoát ra")
	}
}

func TestPrivateAddressBlocked(t *testing.T) {
	err := Fetcher{}.Fetch(context.Background(), Source{"https://127.0.0.1/o/r", "gitea", "", ""}, t.TempDir())
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("không công khai")) {
		t.Fatal(err)
	}
}
