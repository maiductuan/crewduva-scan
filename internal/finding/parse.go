// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

type sarif struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				Physical struct {
					Artifact struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

type sarifRule struct {
	ID      string `json:"id"`
	HelpURI string `json:"helpUri"`
	Short   struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	Default struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties map[string]any `json:"properties"`
}

// SARIF đọc báo cáo SARIF 2.1. Đầu ra rỗng hoặc không phải SARIF là lỗi,
// không phải "không có phát hiện". fallback dùng cho công cụ không ghi mức.
func SARIF(data []byte, fallback Severity) ([]Finding, error) {
	var doc sarif
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("đọc SARIF: %w", err)
	}
	if doc.Version == "" || len(doc.Runs) == 0 {
		return nil, fmt.Errorf("đọc SARIF: thiếu version hoặc runs")
	}
	var out []Finding
	for _, run := range doc.Runs {
		rules := map[string]sarifRule{}
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = r
		}
		for _, r := range run.Results {
			rule := rules[r.RuleID]
			level := r.Level
			if level == "" {
				level = rule.Default.Level
			}
			if score, ok := rule.Properties["security-severity"].(string); ok {
				level = score
			}
			title := rule.Short.Text
			if title == "" || title == r.RuleID {
				title, _, _ = strings.Cut(r.Message.Text, "\n")
			}
			severity := ParseSeverity(level)
			if level == "" && fallback != "" {
				severity = fallback
			}
			f := Finding{Rule: r.RuleID, Severity: severity, Title: title, URL: rule.HelpURI}
			if len(r.Locations) > 0 {
				f.Location = r.Locations[0].Physical.Artifact.URI
				f.Line = r.Locations[0].Physical.Region.StartLine
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// Parse chọn bộ đọc theo định dạng plugin khai.
func Parse(format string, data []byte, m Mapping) ([]Finding, error) {
	switch format {
	case "sarif":
		return SARIF(data, Severity(m.Default))
	case "zap":
		return ZAP(data)
	case "json":
		return JSON(data, m)
	}
	return JSONLines(data, m)
}

// Mapping khai đường dẫn (ngăn bằng dấu chấm) trong mỗi bản ghi JSON.
type Mapping struct {
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // đường dẫn; trống thì dùng Default
	Default  string `json:"defaultSeverity"`
	Location string `json:"location"`
	URL      string `json:"url"`
	Line     string `json:"line,omitempty"`
	Records  string `json:"records,omitempty"` // định dạng json: tên mảng chứa bản ghi
}

func lookup(record map[string]any, path string) string {
	if path == "" {
		return ""
	}
	var cur any = record
	for _, part := range strings.Split(path, ".") {
		switch v := cur.(type) {
		case map[string]any:
			cur = v[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(v) {
				return ""
			}
			cur = v[i]
		default:
			return ""
		}
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// JSONLines đọc mỗi dòng một đối tượng JSON. Đầu ra rỗng nghĩa là không có gì.
func JSONLines(data []byte, m Mapping) ([]Finding, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []Finding
	for {
		var record map[string]any
		if err := dec.Decode(&record); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("đọc JSONL: %w", err)
		}
		f, err := fromRecord(record, m)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
}

// ZAP đọc báo cáo JSON của ZAP. Không có site nào nghĩa là chưa dò được gì,
// khác với "không có lỗi".
func ZAP(data []byte) ([]Finding, error) {
	var doc struct {
		Site []struct {
			Name   string `json:"@name"`
			Alerts []struct {
				ID        string `json:"pluginid"`
				Name      string `json:"name"`
				Risk      string `json:"riskcode"`
				Reference string `json:"reference"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("đọc báo cáo ZAP: %w", err)
	}
	if len(doc.Site) == 0 {
		return nil, fmt.Errorf("ZAP không dò được trang nào")
	}
	levels := map[string]Severity{"0": Info, "1": Low, "2": Medium, "3": High}
	var out []Finding
	for _, site := range doc.Site {
		for _, a := range site.Alerts {
			severity, ok := levels[a.Risk]
			if !ok {
				severity = Medium
			}
			out = append(out, Finding{Rule: a.ID, Title: a.Name, Severity: severity, Location: site.Name, URL: link.FindString(a.Reference)})
		}
	}
	return out, nil
}

var link = regexp.MustCompile(`https://[^<\s]+`)

func fromRecord(record map[string]any, m Mapping) (Finding, error) {
	severity := Severity(m.Default)
	if s := lookup(record, m.Severity); s != "" {
		severity = ParseSeverity(s)
	}
	f := Finding{Rule: lookup(record, m.Rule), Title: lookup(record, m.Title), Severity: severity,
		Location: strings.TrimPrefix(lookup(record, m.Location), "./"), URL: lookup(record, m.URL)}
	f.Line, _ = strconv.Atoi(lookup(record, m.Line))
	if f.Title == "" && f.Location == "" {
		return f, fmt.Errorf("bản ghi không khớp khai báo output")
	}
	if f.Title == "" {
		f.Title = f.Location
	}
	return f, nil
}

// ErrPartial: vẫn có phát hiện, nhưng không được coi là kết quả trọn vẹn.
var ErrPartial = errors.New("kết quả thiếu một phần")

// JSON đọc một đối tượng có mảng bản ghi. Có mục trong "errors" nghĩa là công cụ
// đã bỏ sót file, nên không được coi là kết quả trọn vẹn.
type partialError string

func (e partialError) Error() string        { return string(e) }
func (e partialError) Is(target error) bool { return target == ErrPartial }

// skippedError nói rõ file nào công cụ không đọc được.
func skippedError(errs []any) error {
	var names []string
	syntax := true
	for _, item := range errs {
		m, _ := item.(map[string]any)
		name, _ := m["filename"].(string)
		reason, _ := m["reason"].(string)
		syntax = syntax && strings.Contains(reason, "syntax error")
		if name != "" && len(names) < 3 {
			names = append(names, Clean(strings.TrimPrefix(name, "./")))
		}
	}
	text := fmt.Sprintf("công cụ không đọc được %d file", len(errs))
	if syntax {
		text += " vì lỗi cú pháp trong mã"
	}
	if len(names) > 0 {
		text += ": " + strings.Join(names, ", ")
	} else {
		first, _ := json.Marshal(errs[0])
		text += fmt.Sprintf(", ví dụ %.200s", first)
	}
	return partialError(text)
}

func JSON(data []byte, m Mapping) ([]Finding, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("đọc JSON: %w", err)
	}
	records, ok := doc[m.Records].([]any)
	if !ok {
		return nil, fmt.Errorf("đọc JSON: không có mảng %q", m.Records)
	}
	var out []Finding
	for _, r := range records {
		record, _ := r.(map[string]any)
		f, err := fromRecord(record, m)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if errs, _ := doc["errors"].([]any); len(errs) > 0 {
		return out, skippedError(errs)
	}
	return out, nil
}
