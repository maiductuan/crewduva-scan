// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxUpload   = 100 << 20
	maxUnpacked = 500 << 20
	maxFiles    = 20_000
)

// unzip giải nén vào dest. Chặn đường dẫn thoát ra ngoài, liên kết mềm và bom nén.
func unzip(archive *zip.Reader, dest string) error {
	if len(archive.File) > maxFiles {
		return bad("file zip có quá nhiều mục")
	}
	var total int64
	for _, f := range archive.File {
		name := filepath.FromSlash(f.Name)
		if !filepath.IsLocal(name) || strings.Contains(f.Name, `\`) {
			return bad("file zip chứa đường dẫn không an toàn")
		}
		path := filepath.Join(dest, name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
			continue
		}
		if !f.Mode().IsRegular() {
			return bad("file zip chứa liên kết hoặc file đặc biệt")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		in, err := f.Open()
		if err != nil {
			return bad("file zip hỏng")
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			in.Close()
			return err
		}
		// Đếm byte thật, không tin kích thước ghi trong zip.
		n, err := io.Copy(out, io.LimitReader(in, maxUnpacked-total+1))
		in.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return bad("file zip hỏng")
		}
		if total += n; total > maxUnpacked {
			return bad("giải nén ra quá lớn")
		}
	}
	return nil
}
