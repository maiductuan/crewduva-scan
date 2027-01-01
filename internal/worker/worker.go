// SPDX-License-Identifier: AGPL-3.0-only

// Package worker lấy việc trong hàng đợi và chạy.
package worker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/engine"
	"github.com/maiductuan/crewduva-scan/internal/finding"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/secret"
	"github.com/maiductuan/crewduva-scan/internal/store"
	"github.com/maiductuan/crewduva-scan/internal/target"
)

var errCanceled = errors.New("người dùng hủy")
var errSkipped = errors.New("Bỏ qua: mã không có file mà công cụ đọc được")

type Worker struct {
	Store   *store.Store
	Engine  engine.Engine
	Plugins map[string]*plugin.Plugin
	Beat    time.Duration // nhịp ghi tiến độ và xem yêu cầu hủy; mặc định 1 giây
	// Cho tài sản kiểu kho git: tải bản mới vào thư mục tạm trong WorkDir.
	Fetch   repo.Fetcher
	Secrets *secret.Box
	WorkDir string
	shared  *checkouts // Run khởi tạo; nil thì mỗi tác vụ tải riêng
}

// progressReader đọc phần trăm từ stderr theo từng dòng.
type progressReader struct {
	re      *regexp.Regexp
	pending []byte
	percent atomic.Int32 // -1: chưa biết
}

func (r *progressReader) Write(b []byte) (int, error) {
	r.pending = append(r.pending, b...)
	if end := bytes.LastIndexByte(r.pending, '\n'); end >= 0 {
		if all := r.re.FindAllSubmatch(r.pending[:end], -1); all != nil {
			if n, err := strconv.Atoi(string(all[len(all)-1][1])); err == nil && n >= 0 && n <= 100 {
				r.percent.Store(int32(n))
			}
		}
		r.pending = append(r.pending[:0], r.pending[end+1:]...)
	}
	if len(r.pending) > 64<<10 {
		r.pending = r.pending[:0]
	}
	return len(b), nil
}

// Step chạy tối đa một việc; trả về false khi không có việc nào chạy được.
func (w Worker) Step(ctx context.Context) (bool, error) {
	var exclusive []string
	for id, p := range w.Plugins {
		if p.Cache != "" {
			exclusive = append(exclusive, id)
		}
	}
	t, err := w.Store.Claim(ctx, exclusive)
	if err != nil || t == nil {
		return false, err
	}
	// Vẫn ghi được trạng thái khi máy chủ đang tắt.
	save := context.WithoutCancel(ctx)
	p := w.Plugins[t.Plugin]
	if p == nil || !p.Accepts(t.Kind) {
		return true, w.Store.Fail(save, t.ID, "plugin không còn hoặc không hợp mục tiêu")
	}

	run, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	opts := sandbox.Options{Task: t.ID}
	var progress *progressReader
	if p.Progress != "" {
		progress = &progressReader{re: regexp.MustCompile(p.Progress)} // đã kiểm khi nạp plugin
		progress.percent.Store(-1)
		opts.Stderr = progress
	}
	beat := w.Beat
	if beat == 0 {
		beat = time.Second
	}
	var watcher sync.WaitGroup
	done := make(chan struct{})
	watcher.Go(func() {
		tick := time.NewTicker(beat)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				var percent *int
				if progress != nil {
					if n := int(progress.percent.Load()); n >= 0 {
						percent = &n
					}
				}
				stop, err := w.Store.Heartbeat(save, t.ID, percent)
				if err != nil {
					slog.Error("nhịp", "task", t.ID, "err", err)
				} else if stop {
					cancel(errCanceled)
				}
			}
		}
	})
	found, err := func() ([]finding.Finding, error) {
		value := t.Value
		if t.Kind == "git" {
			var dir string
			var err error
			if w.shared == nil {
				dir, err = w.checkout(run, t)
				if dir != "" {
					defer os.RemoveAll(dir)
				}
			} else {
				// Bản tải dùng chung không bị hủy theo một tác vụ đơn lẻ.
				dir, err = w.shared.acquire(t, func() (string, error) { return w.checkout(ctx, t) })
				if err == nil {
					defer w.shared.release(t)
				}
			}
			if err != nil {
				return nil, err
			}
			value = dir
		}
		if t.Kind == "git" || t.Kind == "source" {
			// Chỉ để giao diện mời đúng công cụ; không nhận được thì vẫn quét.
			if exts, err := target.Extensions(value); err != nil {
				slog.Warn("nhận ngôn ngữ", "task", t.ID, "err", err)
			} else {
				// Ngôn ngữ của tài sản lấy theo nhánh chính, không theo pull request.
				if t.PR == 0 {
					if err := w.Store.SetExtensions(save, t.TargetID, exts); err != nil {
						slog.Warn("lưu ngôn ngữ", "task", t.ID, "err", err)
					}
				}
				// Kho git chọn công cụ trước khi biết ngôn ngữ: không có gì để đọc thì khỏi chạy.
				if !p.Reads(exts) {
					return nil, errSkipped
				}
			}
		}
		found, err := w.Engine.Scan(run, p, value, t.Verified, opts)
		if t.Kind == "git" || t.Kind == "source" {
			finding.AttachSnippets(value, found, p.Category == "secrets")
		}
		return found, err
	}()
	close(done)
	watcher.Wait()

	switch {
	case errors.Is(context.Cause(run), errCanceled):
		return true, w.Store.Canceled(save, t.ID)
	case err != nil && ctx.Err() != nil:
		return true, w.Store.Requeue(save, t.ID)
	case errors.Is(err, errSkipped):
		return true, w.Store.Complete(save, t, nil, err.Error())
	case errors.Is(err, engine.ErrIncomplete):
		return true, w.Store.Complete(save, t, found, err.Error())
	case err != nil:
		return true, w.Store.Fail(save, t.ID, err.Error())
	}
	return true, w.Store.Complete(save, t, found, "")
}

func (w Worker) checkout(ctx context.Context, t *store.Task) (string, error) {
	source := repo.Source{URL: t.Value, Provider: t.Provider, Ref: t.Ref}
	if len(t.Secret) > 0 {
		token, err := w.Secrets.Open(t.Secret, t.Value)
		if err != nil {
			return "", errors.New("không giải mã được khóa đọc kho; CREWDUVA_SECRET_KEY có bị đổi không")
		}
		source.Token = token
	}
	if err := os.MkdirAll(w.WorkDir, 0o755); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(w.WorkDir, "git-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return dir, err
	}
	return dir, w.Fetch.Fetch(ctx, source, dir)
}

func (w Worker) loop(ctx context.Context) {
	for ctx.Err() == nil {
		busy, err := w.Step(ctx)
		if err != nil {
			slog.Error("worker", "err", err)
		}
		if !busy || err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

// Run chạy n worker cho tới khi ctx bị hủy và mọi việc dở đã được trả lại.
func (w Worker) Run(ctx context.Context, n int) {
	var all sync.WaitGroup
	w.shared = &checkouts{}
	sweep := func() {
		w.shared.sweep(func(target int64, batch string) (bool, error) { return w.Store.Pending(ctx, target, batch) })
	}
	// Bản tải bỏ lại từ lần chạy trước.
	if old, err := filepath.Glob(filepath.Join(w.WorkDir, "git-*")); err == nil {
		for _, dir := range old {
			if info, err := os.Stat(dir); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
				os.RemoveAll(dir)
			}
		}
	}
	all.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
				sweep()
			}
		}
	})
	for range n {
		all.Go(func() { w.loop(ctx) })
	}
	all.Go(func() {
		for {
			if err := w.Store.EnqueueDue(ctx); err != nil && ctx.Err() == nil {
				slog.Error("lịch quét", "err", err)
			}
			ids, err := w.Store.RequeueStale(ctx)
			if err != nil && ctx.Err() == nil {
				slog.Error("trả việc dở", "err", err)
			}
			for _, id := range ids {
				sandbox.Remove(id)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	})
	all.Wait()
}
