// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

func TestSafe(t *testing.T) {
	tpl := func(extra, http string) []byte {
		return []byte("id: x\ninfo:\n  name: x\n  tags: exposure\n" + extra + "http:\n" + http)
	}
	ok := "  - method: GET\n    path: ['{{BaseURL}}/.git/config']\n"
	if !safe(tpl("", ok)) || !safe(tpl("", "  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n")) {
		t.Fatal("mẫu chỉ đọc phải được phép")
	}
	for name, data := range map[string][]byte{
		"flow":             tpl("flow: http(1)\n", ok),
		"post":             tpl("", "  - method: POST\n    path: ['{{BaseURL}}/']\n"),
		"host khác":        tpl("", "  - raw:\n      - |\n        GET /user HTTP/1.1\n        Host: api.github.com\n"),
		"@Host":            tpl("", "  - raw:\n      - |\n        @Host: https://api.github.com\n        GET /user HTTP/1.1\n"),
		"metadata":         tpl("", "  - raw:\n      - |\n        GET /latest/meta-data/ HTTP/1.1\n        Host: 169.254.169.254\n"),
		"đổi host":         tpl("", "  - method: GET\n    path: ['{{BaseURL}}.evil.com/']\n"),
		"url trong query":  tpl("", "  - method: GET\n    path: ['{{BaseURL}}/?u=http://x']\n"),
		"biến từ phản hồi": tpl("", "  - method: GET\n    path: ['{{BaseURL}}/{{token}}']\n"),
		"authorization":    tpl("", "  - method: GET\n    path: ['{{BaseURL}}/']\n    headers:\n      Authorization: Bearer x\n"),
		"payload":          tpl("", "  - method: GET\n    path: ['{{BaseURL}}/']\n    payloads: {a: [b]}\n"),
		"body":             tpl("", "  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n\n        a=1\n"),
		"vượt quyền":       tpl("", "  - method: GET\n    path: ['{{BaseURL}}/a.json;%0aa.css']\n"),
		"lấy mật khẩu":     tpl("", "  - method: GET\n    path: ['{{BaseURL}}/home/users.json?p=rep:password']\n"),
		"tag token":        []byte("id: x\ninfo:\n  tags: exposure,token\nhttp:\n" + ok),
	} {
		if safe(data) {
			t.Error("phải bị loại:", name)
		}
	}
}
