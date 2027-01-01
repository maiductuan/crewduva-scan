// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/maiductuan/crewduva-scan/internal/store"
)

func TestCheckoutShared(t *testing.T) {
	var cache checkouts
	var downloads atomic.Int32
	dir := t.TempDir() + "/src"
	download := func() (string, error) {
		downloads.Add(1)
		return dir, os.Mkdir(dir, 0o755)
	}
	task := &store.Task{TargetID: 1, Ref: "abc", Batch: "t1"}
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if got, err := cache.acquire(task, download); err != nil || got != dir {
				t.Error(got, err)
			}
			cache.release(task)
		})
	}
	all.Wait()
	if n := downloads.Load(); n != 1 {
		t.Fatal("phải tải đúng một lần, được", n)
	}
	more := true
	pending := func(int64, string) (bool, error) { return more, nil }
	cache.sweep(pending)
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("còn tác vụ chờ mà đã xóa")
	}
	more = false
	cache.sweep(pending)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("xong lượt mà không xóa", err)
	}
	// Tải lỗi không được nhớ.
	boom := func() (string, error) { return "", errors.New("429") }
	if _, err := cache.acquire(task, boom); err == nil {
		t.Fatal("phải lỗi")
	}
	if _, err := cache.acquire(task, download); err != nil {
		t.Fatal("lần sau phải tải lại", err)
	}
}
