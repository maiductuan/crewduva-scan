// SPDX-License-Identifier: AGPL-3.0-only

// Package finding chuẩn hóa kết quả của mọi công cụ về một dạng.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"strings"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

var rank = map[Severity]int{Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0}

type Finding struct {
	Fingerprint string   `json:"fingerprint"`
	Plugin      string   `json:"plugin"`
	Rule        string   `json:"rule"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Location    string   `json:"location"`
	Line        int      `json:"line,omitempty"`
	URL         string   `json:"url,omitempty"`
	// Vài dòng mã quanh Line, đã che khóa; bắt đầu từ dòng SnippetStart.
	Snippet      string `json:"snippet,omitempty"`
	SnippetStart int    `json:"snippetStart,omitempty"`
}

// ParseSeverity nhận cả tên mức và điểm CVSS. Không nhận ra thì coi là medium
// để không âm thầm hạ mức một lỗi chưa rõ.
func ParseSeverity(s string) Severity {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case "critical", "high", "medium", "low", "info":
		return Severity(v)
	case "error":
		return High
	case "warning", "moderate":
		return Medium
	case "note", "none", "unknown-info", "informational":
		return Low
	}
	if score, err := strconv.ParseFloat(v, 64); err == nil {
		switch {
		case score >= 9:
			return Critical
		case score >= 7:
			return High
		case score >= 4:
			return Medium
		case score > 0:
			return Low
		}
		return Info
	}
	return Medium
}

// Normalize gắn vân tay, bỏ bản trùng và xếp mức nặng trước.
// Vân tay không chứa số dòng để một phát hiện không thành "mới" khi mã dịch đi.
const maxField = 2000

// Clean bỏ byte mà Postgres từ chối và cắt chuỗi quá dài.
func Clean(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
	if len(s) > maxField {
		s = strings.ToValidUTF8(s[:maxField], "")
	}
	return s
}

func Normalize(plugin string, in []Finding) []Finding {
	seen := map[string]int{}
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		f.Plugin = plugin
		// Chữ lấy từ mã bị quét: byte NUL hay UTF-8 hỏng làm Postgres từ chối cả lượt.
		f.Rule, f.Title, f.Location, f.URL = Clean(f.Rule), Clean(f.Title), Clean(f.Location), Clean(f.URL)
		f.Line = min(max(f.Line, 0), math.MaxInt32)
		base := strings.Join([]string{plugin, f.Rule, f.Location, f.Title}, "\x00")
		key := base + "\x00" + strconv.Itoa(f.Line)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = 0
		sum := sha256.Sum256([]byte(base + "\x00" + strconv.Itoa(seen[base])))
		seen[base]++
		f.Fingerprint = hex.EncodeToString(sum[:12])
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] > rank[out[j].Severity] })
	return out
}
