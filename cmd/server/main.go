// SPDX-License-Identifier: AGPL-3.0-only

// Lệnh server chạy API, giao diện đã build và (mặc định) một worker.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/api"
	"github.com/maiductuan/crewduva-scan/internal/engine"
	"github.com/maiductuan/crewduva-scan/internal/guard"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/secret"
	"github.com/maiductuan/crewduva-scan/internal/store"
	"github.com/maiductuan/crewduva-scan/internal/worker"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func web(dir string, apiHandler http.Handler) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		if info, err := os.Stat(filepath.Join(dir, filepath.Clean("/"+r.URL.Path))); err != nil || info.IsDir() {
			http.ServeFile(w, r, filepath.Join(dir, "index.html"))
			return
		}
		files.ServeHTTP(w, r)
	})
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("thiếu DATABASE_URL")
	}
	plugins, err := plugin.Load(env("CREWDUVA_PLUGINS", "plugins"))
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, url)
	if err != nil {
		return err
	}
	defer db.DB.Close()
	root, err := filepath.Abs(env("CREWDUVA_SOURCE_ROOT", "data/sources"))
	if err != nil {
		return err
	}
	sandbox.GuardImage = env("CREWDUVA_GUARD_IMAGE", "crewduva-scan:local")
	sandbox.AllowPull = os.Getenv("CREWDUVA_PULL") == "1"
	// CREWDUVA_WORKERS=0: máy này chỉ phục vụ API, worker chạy ở nơi khác.
	workers, err := strconv.Atoi(env("CREWDUVA_WORKERS", "3"))
	if err != nil || workers < 0 || workers > 32 {
		return errors.New("CREWDUVA_WORKERS phải từ 0 đến 32")
	}
	box, err := secret.Load(os.Getenv("CREWDUVA_SECRET_KEY"), filepath.Join(filepath.Dir(root), "secret.key"))
	if err != nil {
		return err
	}
	fetcher := repo.Fetcher{AllowPrivate: strings.FieldsFunc(os.Getenv("CREWDUVA_GIT_PRIVATE_HOSTS"), func(r rune) bool { return r == ',' || r == ' ' })}
	var running sync.WaitGroup
	defer running.Wait() // chạy trước db.Close: worker còn phải ghi trạng thái
	defer stop()
	if workers > 0 {
		running.Go(func() {
			worker.Worker{Store: db, Engine: engine.New(), Plugins: plugins, Fetch: fetcher, Secrets: box,
				WorkDir: filepath.Join(root, "tmp")}.Run(ctx, workers)
		})
	}
	s := &api.Server{Secrets: box, Fetch: fetcher, Store: db, Plugins: plugins, Targets: api.DefaultTargets(root),
		SecureCookie: env("CREWDUVA_SECURE_COOKIE", "1") == "1", AllowSignup: env("CREWDUVA_SIGNUP", "0") == "1"}
	if email := os.Getenv("CREWDUVA_ADMIN_EMAIL"); email != "" {
		created, err := s.Bootstrap(ctx, email, os.Getenv("CREWDUVA_ADMIN_PASSWORD"))
		if err != nil {
			return err
		}
		if created {
			slog.Info("đã tạo quản trị viên đầu tiên", "email", email)
		}
	}
	server := &http.Server{Addr: env("CREWDUVA_ADDR", "127.0.0.1:4200"), Handler: web(env("CREWDUVA_WEB", "web/dist"), s.Handler()),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	slog.Info("đang chạy", "addr", server.Addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	if len(os.Args) > 2 && os.Args[1] == "guard" {
		policy := guard.Policy{Public: os.Args[2] == "public"}
		if !policy.Public {
			if len(os.Args) != 5 {
				os.Exit(2)
			}
			policy = guard.Policy{Host: os.Args[2], Ports: strings.Split(os.Args[3], ","), Dial: os.Args[4]}
		}
		listener, err := net.Listen("tcp", ":8080")
		if err != nil {
			slog.Error("guard", "err", err)
			os.Exit(1)
		}
		slog.Info("guard ready", "host", policy.Host)
		slog.Error("guard", "err", http.Serve(listener, guard.Handler(policy)))
		os.Exit(1)
	}
	if err := run(); err != nil {
		slog.Error("dừng", "err", err)
		os.Exit(1)
	}
}
