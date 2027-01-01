// SPDX-License-Identifier: AGPL-3.0-only

package api_test

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Đặc tả OpenAPI phải khớp đúng các đường dẫn máy chủ đăng ký.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	source, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, m := range regexp.MustCompile(`s\.route\(mux, "([A-Z]+ [^"]+)"`).FindAllSubmatch(source, -1) {
		routes = append(routes, string(m[1]))
	}
	data, err := os.ReadFile("../../web/public/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	var documented []string
	for path, methods := range spec.Paths {
		for method := range methods {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	slices.Sort(routes)
	slices.Sort(documented)
	if !slices.Equal(routes, documented) {
		t.Errorf("đặc tả lệch:\nmáy chủ: %v\nopenapi: %v", routes, documented)
	}
}
