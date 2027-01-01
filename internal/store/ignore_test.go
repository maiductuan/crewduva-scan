// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"regexp"
	"testing"
)

func TestPathRegex(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{".env.example", ".env.example", true},
		{".env.example", "apps/api/.env.example", true},
		{".env.example", "a.env.example", false},
		{"**/test/**", "test/a.js", true},
		{"**/test/**", "src/test/x/a.js", true},
		{"**/test/**", "src/contest/a.js", false},
		{"apps/web/*.tsx", "apps/web/page.tsx", true},
		{"apps/web/*.tsx", "apps/web/c/page.tsx", false},
		{"e2e/", "e2e/a/b.ts", true},
		{"tài liệu/*.md", "tài liệu/a.md", true},
		{"a(b).js", "a(b).js", true},
		{"a.js", "abjs", false},
		{"/.env", ".env", true},
		{"/.env", "apps/.env", false},
		{"/src/a/", "src/a/b.ts", true},
	} {
		if got := regexp.MustCompile(PathRegex(c.pattern)).MatchString(c.path); got != c.want {
			t.Errorf("%q với %q: %v", c.pattern, c.path, got)
		}
	}
}
