// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// PullInfo là thông tin của một pull request hay merge request.
type PullInfo struct{ SHA, Title, Base string }

// Pull hỏi máy chủ git commit mới nhất của một pull request.
func (f Fetcher) Pull(ctx context.Context, s Source, number int) (PullInfo, error) {
	req, err := s.request(ctx)
	if err != nil {
		return PullInfo{}, err
	}
	// Đổi đường dẫn tải mã thành đường dẫn đọc pull request, giữ nguyên máy chủ và khóa.
	path := req.URL.EscapedPath()
	switch s.Provider {
	case "github":
		path = path[:strings.LastIndex(path, "/zipball")] + "/pulls/"
	case "gitlab":
		path = strings.TrimSuffix(path, "/repository/archive.zip") + "/merge_requests/"
	default:
		path = path[:strings.LastIndex(path, "/archive/")] + "/pulls/"
	}
	address, err := req.URL.Parse(path + strconv.Itoa(number))
	if err != nil {
		return PullInfo{}, err
	}
	req.URL = address
	res, err := f.do(req)
	if err != nil {
		return PullInfo{}, fmt.Errorf("không hỏi được máy chủ git: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return PullInfo{}, fmt.Errorf("máy chủ git trả %d. Kiểm tra số pull request và khóa đọc", res.StatusCode)
	}
	var doc struct {
		Title string `json:"title"`
		Head  struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
		SHA          string `json:"sha"` // GitLab
		TargetBranch string `json:"target_branch"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&doc); err != nil {
		return PullInfo{}, errors.New("máy chủ git trả dữ liệu không đọc được")
	}
	return PullInfo{SHA: doc.Head.SHA + doc.SHA, Title: doc.Title, Base: doc.Base.Ref + doc.TargetBranch}, nil
}
