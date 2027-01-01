// SPDX-License-Identifier: AGPL-3.0-only

// Package i18n dịch thông báo của máy chủ sang tiếng Anh. Câu gốc là tiếng Việt;
// thông báo ghép từ nhiều phần được dịch theo từng đoạn.
package i18n

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
)

// Lang là "vi" hoặc "en": theo X-Lang, không có thì theo Accept-Language, mặc định "en".
func Lang(r *http.Request) string {
	want := cmp.Or(r.Header.Get("X-Lang"), r.Header.Get("Accept-Language"))
	if strings.HasPrefix(strings.ToLower(want), "vi") {
		return "vi"
	}
	return "en"
}

// English dịch các đoạn đã biết, giữ nguyên phần còn lại (tên, số, lỗi của công cụ).
func English(s string) string { return replacer.Replace(s) }

var replacer = func() *strings.Replacer {
	list := slices.Clone(pairs)
	// Đoạn dài thay trước để đoạn ngắn không cắt ngang.
	slices.SortStableFunc(list, func(a, b [2]string) int { return len(b[0]) - len(a[0]) })
	var out []string
	for _, p := range list {
		out = append(out, p[0], p[1])
	}
	return strings.NewReplacer(out...)
}()
