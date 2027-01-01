// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

var defaultBackoff = []time.Duration{5 * time.Second, 20 * time.Second, 60 * time.Second}

const maxWait = 90 * time.Second

// do gửi yêu cầu GET; máy chủ git bảo chậm lại (429, 503) thì chờ rồi thử lại.
func (f Fetcher) do(req *http.Request) (*http.Response, error) {
	backoff := f.Backoff
	if backoff == nil {
		backoff = defaultBackoff
	}
	client := f.client()
	for attempt := 0; ; attempt++ {
		res, err := client.Do(req)
		if err != nil || attempt >= len(backoff) || (res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusServiceUnavailable) {
			return res, err
		}
		wait := backoff[attempt]
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s >= 0 {
			wait = min(time.Duration(s)*time.Second, maxWait)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		res.Body.Close()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(wait):
		}
	}
}
