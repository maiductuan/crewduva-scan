// SPDX-License-Identifier: AGPL-3.0-only

// Package plugin đọc và kiểm tra khai báo công cụ quét.
package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/maiductuan/crewduva-scan/internal/finding"
)

type Plugin struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	License string `json:"license"`
	Target  string `json:"target"` // source | image | domain | url
	// secrets | sca | sast | config | recon | dast
	Category string   `json:"category"`
	Mode     string   `json:"mode"` // passive | active
	Image    string   `json:"image"`
	Args     []string `json:"args"`
	// Thay lệnh mặc định của image, ví dụ "sh" để chuẩn bị trước khi quét.
	Entrypoint string `json:"entrypoint,omitempty"`
	Network    string `json:"network"` // none | egress
	User       string `json:"user,omitempty"`
	Cache      string `json:"cache,omitempty"` // đường dẫn trong container giữ lại giữa các lần chạy
	// Một số công cụ phải ghi vào chính image; container vẫn bị xóa sau mỗi lượt.
	WritableRoot bool  `json:"writableRoot,omitempty"`
	Timeout      int   `json:"timeoutSeconds"`
	OKExit       []int `json:"okExitCodes"`
	// Dòng trong stderr cho biết lượt quét không trọn vẹn dù mã thoát là 0.
	IncompleteOn []string `json:"incompleteOnStderr,omitempty"`
	// Biểu thức có một nhóm số, đọc phần trăm từ stderr.
	Progress string `json:"progress,omitempty"`
	// Lệnh sh chạy trước, trong container riêng CÓ mạng, để tải thư viện vào cache.
	// Chỉ được tải, không được chạy mã của khách; pha quét vẫn theo Network.
	Prepare string `json:"prepare,omitempty"`
	// Pha chuẩn bị chỉ thấy mã của khách khi khai prepareSource.
	PrepareSource bool `json:"prepareSource,omitempty"`
	// File trong thư mục plugin đưa vào stdin của bước prepare (ví dụ lockfile).
	PrepareStdinFile string `json:"prepareStdinFile,omitempty"`
	PrepareStdin     []byte `json:"-"`
	// Đuôi file mà công cụ đọc được; để trống là hợp mọi mã nguồn.
	Files []string `json:"files,omitempty"`
	// Thư mục làm việc khi quét mã; mặc định /src. Đặt nơi khác để công cụ
	// không tự đọc file cấu hình nằm trong mã bị quét.
	Workdir string `json:"workdir,omitempty"`
	// "public": chạy trong mạng kín, chỉ ra được địa chỉ công khai qua proxy gác
	// cổng. Công cụ chủ động luôn đi qua proxy, ghim vào đúng mục tiêu.
	Guard string `json:"guard,omitempty"`
	// File ở gốc mã bị quét mà công cụ tự đọc và không tắt được: phủ bằng file rỗng.
	Mask []string `json:"mask,omitempty"`
	// File cạnh khai báo plugin, đưa vào stdin của công cụ.
	StdinFile string `json:"stdinFile,omitempty"`
	Stdin     []byte `json:"-"`
	Output    struct {
		Format  string          `json:"format"` // sarif | jsonl
		Mapping finding.Mapping `json:"mapping,omitempty"`
	} `json:"output"`
}

// Chỉ nhận công cụ có giấy phép dễ dãi. Thêm giấy phép mới là quyết định pháp lý.
var allowedLicenses = []string{"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"}

var (
	idRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	imageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9./_:-]*@sha256:[0-9a-f]{64}$`)
	userRe  = regexp.MustCompile(`^[0-9]{1,5}:[0-9]{1,5}$`)
	cacheRe = regexp.MustCompile(`^/[a-z0-9/._-]+$`)
)

func (p *Plugin) validate() error {
	checks := []struct {
		ok  bool
		msg string
	}{
		{idRe.MatchString(p.ID), "id không hợp lệ"},
		{p.Name != "", "thiếu name"},
		{slices.Contains(allowedLicenses, p.License), "giấy phép không nằm trong danh sách cho phép"},
		{slices.Contains([]string{"source", "image", "domain", "url"}, p.Target), "target không hỗ trợ"},
		{p.Mode == "passive" || p.Mode == "active", "mode phải là passive hoặc active"},
		{slices.Contains([]string{"secrets", "sca", "sast", "config", "recon", "dast"}, p.Category), "category không hỗ trợ"},
		// SAST chỉ đọc mã; DAST gửi yêu cầu vào hệ thống thật nên luôn cần xác minh sở hữu.
		{p.Category != "sast" || (p.Target == "source" && p.Mode == "passive" && p.Network == "none"), "sast chỉ được đọc mã nguồn, không mạng"},
		{p.Category != "dast" || (p.Mode == "active" && (p.Target == "url" || p.Target == "domain")), "dast phải là quét chủ động"},
		{imageRe.MatchString(p.Image), "image phải ghim @sha256"},
		{p.Network == "none" || p.Network == "egress", "network phải là none hoặc egress"},
		{p.Entrypoint == "" || p.Entrypoint == "sh", "entrypoint chỉ nhận sh"},
		{!slices.ContainsFunc(p.Mask, func(n string) bool { return n == "" || strings.ContainsAny(n, "/,:") }), "mask chỉ nhận tên file ở gốc"},
		{p.Guard == "" || p.Guard == "public" && p.Mode == "passive" && p.Network == "egress", "guard chỉ nhận \"public\", cho plugin thụ động có mạng"},
		{p.Prepare == "" || p.Cache != "", "prepare cần cache để giữ thứ đã tải"},
		{p.User == "" || userRe.MatchString(p.User), "user phải dạng uid:gid"},
		{p.Cache == "" || cacheRe.MatchString(p.Cache), "cache phải là đường dẫn tuyệt đối đơn giản"},
		{p.Output.Format != "json" || p.Output.Mapping.Records != "", "json cần output.mapping.records"},
		{p.Timeout > 0 && p.Timeout <= 3600, "timeoutSeconds phải từ 1 đến 3600"},
		{slices.Contains([]string{"sarif", "jsonl", "json", "zap"}, p.Output.Format), "output.format phải là sarif, jsonl, json hoặc zap"},
		{(p.Output.Format != "jsonl" && p.Output.Format != "json") || p.Output.Mapping.Location != "", "jsonl và json cần output.mapping.location"},
		{p.Target == "source" || slices.Contains(p.Args, "{target}"), "args phải có {target}"},
	}
	if p.Progress != "" {
		re, err := regexp.Compile(p.Progress)
		checks = append(checks, struct {
			ok  bool
			msg string
		}{err == nil && re.NumSubexp() == 1, "progress phải là biểu thức có đúng một nhóm"})
	}
	for _, c := range checks {
		if !c.ok {
			return fmt.Errorf("%s: %s", p.ID, c.msg)
		}
	}
	return nil
}

// Load đọc mọi *.json trong thư mục. Một file sai làm cả lần nạp thất bại.
func Load(dir string) (map[string]*Plugin, error) { return LoadFS(os.DirFS(dir)) }

func LoadFS(fsys fs.FS) (map[string]*Plugin, error) {
	files, err := fs.Glob(fsys, "*.json")
	if err != nil {
		return nil, err
	}
	out := map[string]*Plugin{}
	for _, file := range files {
		data, err := fs.ReadFile(fsys, file)
		if err != nil {
			return nil, err
		}
		var p Plugin
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if err := p.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if p.PrepareStdinFile != "" {
			if p.PrepareStdin, err = fs.ReadFile(fsys, p.PrepareStdinFile); err != nil {
				return nil, fmt.Errorf("%s: %w", p.ID, err)
			}
		}
		if p.StdinFile != "" {
			if p.Stdin, err = fs.ReadFile(fsys, p.StdinFile); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
		if out[p.ID] != nil {
			return nil, fmt.Errorf("%s: id %q bị trùng", file, p.ID)
		}
		out[p.ID] = &p
	}
	return out, nil
}

func Sorted(m map[string]*Plugin) []*Plugin {
	out := make([]*Plugin, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Accepts: plugin quét mã nguồn dùng được cho cả kho git.
func (p *Plugin) Accepts(kind string) bool {
	return p.Target == kind || (p.Target == "source" && kind == "git")
}

// Reads cho biết công cụ có gì để đọc trong mã có các đuôi file này; nil là chưa biết.
func (p *Plugin) Reads(exts []string) bool {
	return len(p.Files) == 0 || exts == nil || slices.ContainsFunc(p.Files, func(e string) bool { return slices.Contains(exts, e) })
}
