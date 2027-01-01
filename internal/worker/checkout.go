// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"fmt"
	"os"
	"sync"

	"github.com/maiductuan/crewduva-scan/internal/store"
)

// checkouts giữ một bản tải cho mọi công cụ của cùng một lượt quét, vì máy chủ
// git từ chối khi tải cùng kho nhiều lần liên tiếp. Công cụ chỉ đọc bản này.
type checkouts struct {
	mu      sync.Mutex
	entries map[string]*checkout
}

type checkout struct {
	target int64
	batch  string
	ready  chan struct{} // đóng khi tải xong
	dir    string
	err    error
	users  int
}

func runKey(t *store.Task) string { return fmt.Sprintf("%d|%s|%s", t.TargetID, t.Ref, t.Batch) }

// acquire trả về thư mục mã của lượt quét, tải nếu chưa có. Lần tải lỗi không
// được nhớ: công cụ sau thử lại.
func (c *checkouts) acquire(t *store.Task, download func() (string, error)) (string, error) {
	key := runKey(t)
	c.mu.Lock()
	e := c.entries[key]
	if e != nil {
		e.users++
		c.mu.Unlock()
		<-e.ready
		return e.dir, e.err
	}
	e = &checkout{target: t.TargetID, batch: t.Batch, ready: make(chan struct{}), users: 1}
	if c.entries == nil {
		c.entries = map[string]*checkout{}
	}
	c.entries[key] = e
	c.mu.Unlock()

	e.dir, e.err = download()
	if e.err != nil {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		if e.dir != "" {
			os.RemoveAll(e.dir)
		}
	}
	close(e.ready)
	return e.dir, e.err
}

func (c *checkouts) release(t *store.Task) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[runKey(t)]; e != nil {
		e.users--
	}
}

// sweep xóa bản tải không còn ai dùng và lượt quét không còn tác vụ chờ.
func (c *checkouts) sweep(pending func(target int64, batch string) (bool, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, e := range c.entries {
		if e.users > 0 {
			continue
		}
		if waiting, err := pending(e.target, e.batch); err == nil && !waiting {
			os.RemoveAll(e.dir)
			delete(c.entries, key)
		}
	}
}
