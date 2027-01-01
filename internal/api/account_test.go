// SPDX-License-Identifier: AGPL-3.0-only

//go:build db

package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/maiductuan/crewduva-scan/internal/finding"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/api"
	"github.com/maiductuan/crewduva-scan/internal/engine"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/repo"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/secret"
	"github.com/maiductuan/crewduva-scan/internal/store"
	"github.com/maiductuan/crewduva-scan/internal/worker"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAccountsReposSchedules(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB.Close()
	if _, err := db.DB.Exec(ctx, `TRUNCATE orgs, users, sessions, targets, tasks, findings, api_tokens CASCADE`); err != nil {
		t.Fatal(err)
	}
	plugins, err := plugin.Load("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	box, err := secret.Load("", filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &api.Server{Store: db, Plugins: plugins, Secrets: box, Targets: api.Targets{SourceRoot: t.TempDir()}}
	if created, err := srv.Bootstrap(ctx, "Boss@Example.com", "mat-khau-quan-tri-1"); err != nil || !created {
		t.Fatal(created, err)
	}
	if created, _ := srv.Bootstrap(ctx, "khac@example.com", "mat-khau-quan-tri-2"); created {
		t.Fatal("chỉ tạo quản trị viên khi database trống")
	}
	web := httptest.NewServer(srv.Handler())
	defer web.Close()
	login := func(email, password string) client {
		jar, _ := cookiejar.New(nil)
		c := client{t, web.URL, &http.Client{Jar: jar, Timeout: 30 * time.Second}}
		c.json("POST", "/api/login", map[string]string{"email": email, "password": password}, 200)
		return c
	}
	admin := login("boss@example.com", "mat-khau-quan-tri-1")

	// Đăng ký công khai đang tắt.
	admin.json("POST", "/api/register", map[string]string{"org": "x", "email": "x@example.com", "password": "mat-khau-du-dai-1"}, 403)

	// Vai trò: người xem không đổi được gì, thành viên không quản lý người.
	member := func(email, role string) client {
		out := admin.json("POST", "/api/members", map[string]string{"email": email, "role": role}, 200)
		return login(email, out.(map[string]any)["password"].(string))
	}
	viewer, dev := member("v@example.com", "viewer"), member("d@example.com", "member")
	admin.json("POST", "/api/members", map[string]string{"email": "z@example.com", "role": "root"}, 400)
	viewer.call("GET", "/api/findings", nil, 200)
	viewer.json("POST", "/api/targets", map[string]string{"kind": "git", "value": "https://github.com/o/r"}, 403)
	dev.call("GET", "/api/members", nil, 403)
	dev.call("GET", "/api/tokens", nil, 403)

	// Kho git: khóa đọc được mã hóa và không bao giờ trả ra.
	id := num(dev.json("POST", "/api/targets", map[string]string{"kind": "git", "value": "https://github.com/o/r.git", "ref": "main", "token": "ghp_bimat"}, 200), "id")
	dev.json("POST", "/api/targets", map[string]string{"kind": "git", "value": "http://github.com/o/r"}, 400)
	listed := dev.call("GET", "/api/targets", nil, 200).([]any)[0].(map[string]any)
	if listed["has_token"] != true || listed["value"] != "https://github.com/o/r" {
		t.Fatal(listed)
	}
	var stored []byte
	if err := db.DB.QueryRow(ctx, `SELECT secret FROM targets WHERE id=$1`, id).Scan(&stored); err != nil || bytes.Contains(stored, []byte("ghp_bimat")) {
		t.Fatal("khóa phải được mã hóa", err)
	}

	// Một tài sản, nhiều công cụ, một cấu hình.
	target := "/api/targets/" + strconv.FormatInt(id, 10)
	config := func(c client, every int, enabled bool, want int, plugins ...string) {
		c.json("PUT", target+"/config", map[string]any{"plugins": plugins, "everyHours": every, "enabled": enabled}, want)
	}
	config(dev, 24, true, 400, "gitleaks", "nuclei") // công cụ không hợp loại tài sản
	config(dev, 24, true, 400)                       // đặt lịch mà chưa chọn công cụ
	dev.json("POST", target+"/scan", map[string]any{}, 400)
	config(dev, 24, true, 200, "trivy-fs", "gitleaks", "gitleaks")

	tasks := func() int { return len(dev.call("GET", "/api/tasks", nil, 200).([]any)) }
	due := func() {
		t.Helper()
		if _, err := db.DB.Exec(ctx, `UPDATE targets SET next_run=now() WHERE next_run IS NOT NULL`); err != nil {
			t.Fatal(err)
		}
		if err := db.EnqueueDue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	due()
	due() // kỳ sau chờ lượt trước xong
	dev.json("POST", target+"/scan", map[string]any{}, 200)
	if n := tasks(); n != 2 {
		t.Fatal("phải có đúng 2 tác vụ, được", n)
	}

	// Khóa trigger: chỉ quản trị tạo, đúng tài sản, tắt tự động thì không chạy.
	dev.json("POST", target+"/hook", map[string]any{}, 403)
	key := admin.json("POST", target+"/hook", map[string]any{}, 200).(map[string]any)["key"].(string)
	hook := func(path, key string, want int) {
		t.Helper()
		req, _ := http.NewRequest("POST", web.URL+path, nil)
		req.Header.Set("X-Crewduva", "1")
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != want {
			t.Fatal(path, res.StatusCode, "muốn", want, err)
		}
		res.Body.Close()
	}
	path := "/api/hooks/" + strconv.FormatInt(id, 10)
	if _, err := db.DB.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}
	hook(path, "sai", 401)
	hook("/api/hooks/999999", key, 401)
	hook(path, key, 200)
	if n := tasks(); n != 2 {
		t.Fatal("trigger phải xếp 2 tác vụ, được", n)
	}

	// Webhook GitHub và GitLab: không có header riêng, xác thực bằng khóa; chỉ push mới quét.
	send := func(body string, headers map[string]string, want int) map[string]any {
		t.Helper()
		if _, err := db.DB.Exec(ctx, `DELETE FROM tasks`); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", web.URL+path, strings.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != want {
			t.Fatal(headers, res.StatusCode, "muốn", want, err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return out
	}
	sign := func(body, secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	const payload = `{"ref":"refs/heads/main","after":"abc123","repository":{"default_branch":"main"}}`
	github := func(event, body, secret string, want int) map[string]any {
		return send(body, map[string]string{"X-GitHub-Event": event, "X-Hub-Signature-256": sign(body, secret), "Content-Type": "application/json"}, want)
	}
	github("push", payload, "sai", 401)
	send(payload, map[string]string{"X-GitHub-Event": "push"}, 401)
	github("ping", `{}`, key, 200)
	if github("push", payload, key, 200)["queued"] != float64(2) {
		t.Fatal("push từ GitHub phải xếp 2 tác vụ")
	}
	form := "payload=" + url.QueryEscape(payload)
	if send(form, map[string]string{"X-GitHub-Event": "push", "X-Hub-Signature-256": sign(form, key), "Content-Type": "application/x-www-form-urlencoded"}, 200)["queued"] != float64(2) {
		t.Fatal("dạng form của GitHub phải chạy được")
	}
	if github("issues", payload, key, 200)["ignored"] == nil || tasks() != 0 {
		t.Fatal("sự kiện khác không được quét")
	}
	gone := `{"ref":"refs/heads/x","after":"0000000000000000000000000000000000000000"}`
	send(gone, map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": "sai"}, 401)
	if send(gone, map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": key}, 200)["ignored"] == nil || tasks() != 0 {
		t.Fatal("xóa nhánh không được quét")
	}
	if send(payload, map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": key}, 200)["queued"] != float64(2) {
		t.Fatal("push từ GitLab phải xếp 2 tác vụ")
	}
	// Pull request: chỉ khi mã đổi và nhắm vào nhánh chính; kết quả riêng; CI hỏi được.
	if _, err := db.DB.Exec(ctx, `UPDATE targets SET kind='git' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	pr := func(action, base, sha string) string {
		return fmt.Sprintf(`{"action":%q,"number":7,"repository":{"default_branch":"main"},"pull_request":{"title":"Sửa","head":{"sha":%q},"base":{"ref":%q}}}`, action, sha, base)
	}
	for _, body := range []string{pr("labeled", "main", "abcdef1")} {
		if github("pull_request", body, key, 200)["ignored"] == nil || tasks() != 0 {
			t.Fatal("phải bỏ qua", body)
		}
	}
	if github("pull_request", pr("opened", "main", "abcdef1"), key, 200)["queued"] != float64(2) {
		t.Fatal("pull request phải xếp 2 tác vụ")
	}
	mr := `{"object_attributes":{"iid":8,"action":"update","target_branch":"main","last_commit":{"id":"abcdef2"}},"project":{"default_branch":"main"}}`
	headers := map[string]string{"X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": key}
	if send(mr, headers, 200)["ignored"] == nil {
		t.Fatal("update không đổi mã phải bỏ qua")
	}
	if send(strings.Replace(mr, `"action":"update"`, `"action":"open"`, 1), headers, 200)["queued"] != float64(2) {
		t.Fatal("merge request phải xếp 2 tác vụ")
	}
	result := func(sha, k string, want int) map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", web.URL+path+"/pulls/7?sha="+sha, nil)
		req.Header.Set("Authorization", "Bearer "+k)
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != want {
			t.Fatal("kết quả PR", res.StatusCode, "muốn", want, err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return out
	}
	github("pull_request", pr("synchronize", "main", "abcdef3"), key, 200)
	result("abcdef3", "sai", 401)
	result("1234567", key, 404)
	if result("abcdef3", key, 200)["status"] != "pending" {
		t.Fatal("đang chờ phải là pending")
	}
	// Một công cụ xong với hai lỗi; công cụ kia lỗi.
	var org int64
	if err := db.DB.QueryRow(ctx, `SELECT org_id FROM targets WHERE id=$1`, id).Scan(&org); err != nil {
		t.Fatal(err)
	}
	found := finding.Normalize("gitleaks", []finding.Finding{{Rule: "cu", Title: "cũ", Location: "a", Severity: "high"}, {Rule: "moi", Title: "mới", Location: "b", Severity: "critical"}})
	var running store.Task
	if err := db.DB.QueryRow(ctx, `SELECT id FROM tasks WHERE pr=7 AND plugin='gitleaks'`).Scan(&running.ID); err != nil {
		t.Fatal(err)
	}
	running.OrgID, running.TargetID, running.Plugin, running.PR = org, id, "gitleaks", 7
	if err := db.Complete(ctx, &running, found, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(ctx, `UPDATE tasks SET status='failed' WHERE status='queued'`); err != nil {
		t.Fatal(err)
	}
	got := result("abcdef3", key, 200)
	counts := got["findings"].(map[string]any)
	if got["status"] != "failed" || counts["critical"] != float64(1) || counts["high"] != float64(1) {
		t.Fatal("kết quả PR sai", got)
	}
	list := dev.call("GET", target+"/pulls", nil, 200).([]any)[0].(map[string]any)
	if list["failed"] != float64(1) {
		t.Fatal("phải đếm một công cụ lỗi", list)
	}
	// Chạy lại thành công thì lần lỗi cũ không còn tính.
	if _, err := db.DB.Exec(ctx, `INSERT INTO tasks (org_id,target_id,plugin,pr,sha,status)
		SELECT org_id,target_id,plugin,pr,sha,'done' FROM tasks WHERE status='failed'`); err != nil {
		t.Fatal(err)
	}
	if again := dev.call("GET", target+"/pulls", nil, 200).([]any)[0].(map[string]any); again["failed"] != float64(0) {
		t.Fatal("vẫn đếm lần chạy cũ", again)
	}
	if list["total"] != float64(2) || len(dev.call("GET", target+"/pulls/7", nil, 200).([]any)) != 2 {
		t.Fatal("danh sách PR sai", list)
	}
	// Kho git chỉ quét nhánh đang theo dõi.
	for _, c := range []struct {
		kind, ref, pushed string
		skip              bool
	}{
		{"git", "", "refs/heads/main", false},
		{"git", "", "refs/heads/dev", true},
		{"git", "dev", "refs/heads/dev", false},
		{"git", "v1", "refs/tags/v1", false},
		{"image", "", "refs/heads/dev", false},
	} {
		event := fmt.Sprintf(`{"ref":%q,"after":"a1","project":{"default_branch":"main"}}`, c.pushed)
		if got := api.PushIgnored([]byte(event), c.kind, c.ref) != ""; got != c.skip {
			t.Fatal("lọc nhánh sai", c)
		}
	}
	if _, err := db.DB.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}

	config(dev, 24, false, 200, "gitleaks")
	if _, err := db.DB.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}
	hook(path, key, 409)
	due()
	if n := tasks(); n != 0 {
		t.Fatal("đang tắt mà vẫn tự chạy", n)
	}
	admin.call("DELETE", target+"/hook", nil, 200)
	hook(path, key, 401)

	// Worker chạy từng công cụ; ở đây chỉ để lại một tác vụ.
	if _, err := db.DB.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}
	dev.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "gitleaks"}, 200)
	// Worker tải kho, quét thư mục vừa tải, rồi xóa.
	var zipped bytes.Buffer
	z := zip.NewWriter(&zipped)
	f, _ := z.Create("o-r-1/app.env")
	_, _ = f.Write([]byte("x"))
	_ = z.Close()
	var scanned string
	work := t.TempDir()
	w := worker.Worker{Store: db, Plugins: plugins, Secrets: box, WorkDir: work,
		Fetch: repo.Fetcher{Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer ghp_bimat" {
				t.Error("thiếu khóa đọc")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(zipped.Bytes()))}, nil
		})}},
		Engine: engine.Engine{Run: func(_ context.Context, _ *plugin.Plugin, dir string, _ sandbox.Options) (sandbox.Result, error) {
			scanned = dir
			if _, err := os.Stat(filepath.Join(dir, "app.env")); err != nil {
				t.Error(err)
			}
			return sandbox.Result{Stdout: []byte(`{"version":"2.1.0","runs":[{}]}`)}, nil
		}}}
	if busy, err := w.Step(ctx); err != nil || !busy {
		t.Fatal(busy, err)
	}
	status := dev.call("GET", "/api/tasks", nil, 200).([]any)[0].(map[string]any)
	if status["status"] != "done" {
		t.Fatal(status)
	}
	if left, _ := os.ReadDir(work); scanned == "" || len(left) != 0 {
		t.Fatal("thư mục tạm chưa được xóa", scanned, left)
	}

	// Khóa API chỉ nộp được báo cáo.
	token := admin.json("POST", "/api/tokens", map[string]string{"name": "ci"}, 200).(map[string]any)["token"].(string)
	ci := func(method, path, key string, want int) {
		t.Helper()
		body := `{"target":"ci","tool":"gitleaks","sarif":{"version":"2.1.0","runs":[{}]}}`
		req, _ := http.NewRequest(method, web.URL+path, bytes.NewReader([]byte(body)))
		req.Header.Set("X-Crewduva", "1")
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d, muốn %d", method, path, res.StatusCode, want)
		}
	}
	ci("POST", "/api/import", token, 200)
	ci("GET", "/api/findings", token, 401)
	ci("POST", "/api/import", "crewduva_sai", 401)

	// Ngôn ngữ được lưu lại; công cụ không có file để đọc thì không chạy nữa.
	dev.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "gosec"}, 400)
	if _, err := db.DB.Exec(ctx, `INSERT INTO tasks (org_id,target_id,plugin) SELECT org_id,id,'gosec' FROM targets WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	scanned = ""
	if busy, err := w.Step(ctx); err != nil || !busy {
		t.Fatal(busy, err)
	}
	var note string
	if err := db.DB.QueryRow(ctx, `SELECT error FROM tasks WHERE plugin='gosec' AND status='done'`).Scan(&note); err != nil || scanned != "" || !strings.HasPrefix(note, "Bỏ qua") {
		t.Fatal(err, scanned, note)
	}

	// Xóa tài sản kéo theo tác vụ và lịch.
	dev.call("DELETE", "/api/targets/"+strconv.FormatInt(id, 10), nil, 403)
	admin.call("DELETE", "/api/targets/"+strconv.FormatInt(id, 10), nil, 200)

	// Đổi mật khẩu đá mọi phiên khác.
	second := login("boss@example.com", "mat-khau-quan-tri-1")
	admin.json("POST", "/api/password", map[string]string{"current": "sai", "next": "mat-khau-moi-du-dai"}, 400)
	admin.json("POST", "/api/password", map[string]string{"current": "mat-khau-quan-tri-1", "next": "mat-khau-moi-du-dai"}, 200)
	admin.call("GET", "/api/me", nil, 200)
	second.call("GET", "/api/me", nil, 401)
}
