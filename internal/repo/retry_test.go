// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type answers []int

func (a *answers) RoundTrip(*http.Request) (*http.Response, error) {
	code := (*a)[0]
	*a = (*a)[1:]
	return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {"0"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

func TestRetryWhenRateLimited(t *testing.T) {
	for _, c := range []struct {
		codes answers
		want  int
	}{{answers{429, 503, 200}, 200}, {answers{404}, 404}, {answers{429, 429, 429, 429}, 429}} {
		queue := c.codes
		f := Fetcher{Client: &http.Client{Transport: &queue}, Backoff: []time.Duration{0, 0, 0}}
		req, _ := http.NewRequest("GET", "https://git.example/x", nil)
		res, err := f.do(req)
		if err != nil || res.StatusCode != c.want {
			t.Fatal(c.codes, err, res)
		}
	}
}
