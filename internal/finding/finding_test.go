// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSARIF(t *testing.T) {
	got, err := SARIF([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[
	{"id":"CVE-1","shortDescription":{"text":"lỗi A"},"properties":{"security-severity":"9.8"}}]}},
	"results":[{"ruleId":"CVE-1","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go.mod"},"region":{"startLine":3}}}]},
	{"ruleId":"leak","message":{"text":"lộ khóa\nchi tiết"}}]}]}`), "")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
	if got[0].Severity != Critical || got[0].Line != 3 || got[0].Location != "go.mod" {
		t.Errorf("sai phát hiện đầu: %+v", got[0])
	}
	if got[1].Severity != Medium || got[1].Title != "lộ khóa" {
		t.Errorf("sai phát hiện sau: %+v", got[1])
	}
}

func TestEmptyOrWrongOutputIsError(t *testing.T) {
	for _, in := range []string{"", "{}", "panic: x", `{"version":"2.1.0","runs":[]}`} {
		if _, err := SARIF([]byte(in), ""); err == nil {
			t.Errorf("SARIF(%q) phải lỗi", in)
		}
	}
	for _, in := range []string{"[FTL] no templates", `{"error":"x"}`} {
		if _, err := JSONLines([]byte(in), Mapping{Location: "host"}); err == nil {
			t.Errorf("JSONLines(%q) phải lỗi", in)
		}
	}
}

func TestJSONLines(t *testing.T) {
	m := Mapping{Rule: "template-id", Title: "info.name", Severity: "info.severity", Location: "matched-at", URL: "info.reference.0"}
	got, err := JSONLines([]byte(`{"template-id":"t","info":{"name":"N","severity":"high","reference":["https://x"]},"matched-at":"https://a"}`+"\n"), m)
	if err != nil || len(got) != 1 || got[0].Severity != High || got[0].URL != "https://x" {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestNormalize(t *testing.T) {
	a := Finding{Rule: "r", Location: "f", Title: "t", Line: 1, Severity: Low}
	b := a
	b.Line = 9
	c := Finding{Rule: "z", Severity: Critical}
	got := Normalize("p", []Finding{a, a, b, c})
	if len(got) != 3 || got[0].Severity != Critical {
		t.Fatalf("got %+v", got)
	}
	if got[1].Fingerprint == got[2].Fingerprint {
		t.Error("hai chỗ khác nhau phải khác vân tay")
	}
	moved := a
	moved.Line = 50
	if Normalize("p", []Finding{moved})[0].Fingerprint != got[1].Fingerprint {
		t.Error("mã dịch dòng không được đổi vân tay")
	}
}

func TestZAP(t *testing.T) {
	got, err := ZAP([]byte(`{"site":[{"@name":"https://a","alerts":[{"pluginid":"10038","name":"CSP","riskcode":"2","reference":"<p>https://x.test/csp</p>"}]}]}`))
	if err != nil || len(got) != 1 || got[0].Severity != Medium || got[0].URL != "https://x.test/csp" {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := ZAP([]byte(`{"site":[]}`)); err == nil {
		t.Fatal("không dò được trang nào phải là lỗi")
	}
}

func TestJSONReportsSkippedFiles(t *testing.T) {
	m := Mapping{Records: "results", Location: "filename", Line: "line_number", Severity: "sev", Title: "text"}
	got, err := JSON([]byte(`{"errors":[],"results":[{"filename":"./a.py","line_number":4,"sev":"HIGH","text":"x"}]}`), m)
	if err != nil || len(got) != 1 || got[0].Location != "a.py" || got[0].Line != 4 || got[0].Severity != High {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := JSON([]byte(`{"errors":[{"filename":"b.py"}],"results":[]}`), m); err == nil {
		t.Fatal("bỏ sót file phải là lỗi")
	}
}

func TestNormalizeCleansHostileText(t *testing.T) {
	got := Normalize("x", []Finding{{Title: "a\x00b\xff", Location: strings.Repeat("ả", 3000), Line: 1 << 40}})
	if got[0].Title != "ab\uFFFD" || got[0].Line != 1<<31-1 || len(got[0].Location) > maxField || !utf8.ValidString(got[0].Location) {
		t.Fatalf("%q %d %d", got[0].Title, got[0].Line, len(got[0].Location))
	}
}
