// SPDX-License-Identifier: AGPL-3.0-only

//go:build db

// Cần Postgres: TEST_DATABASE_URL=... go test -tags db ./internal/api
package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/api"
	"github.com/maiductuan/crewduva-scan/internal/engine"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
	"github.com/maiductuan/crewduva-scan/internal/store"
	"github.com/maiductuan/crewduva-scan/internal/worker"
)

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c client) call(method, path string, body []byte, want int) any {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	req.Header.Set("X-Crewduva", "1")
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		c.t.Fatalf("%s %s: %d (muốn %d) %s", method, path, res.StatusCode, want, data)
	}
	var out any
	_ = json.Unmarshal(data, &out)
	return out
}

func (c client) json(method, path string, in any, want int) any {
	b, _ := json.Marshal(in)
	return c.call(method, path, b, want)
}

func num(v any, key string) int64 { return int64(v.(map[string]any)[key].(float64)) }

func sarif(ids ...string) map[string]any {
	results := []map[string]any{}
	for _, id := range ids {
		results = append(results, map[string]any{"ruleId": id, "level": "error", "message": map[string]string{"text": id}})
	}
	return map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"results": results}}}
}

func archive(name string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, _ := w.Create(name)
	f.Write([]byte("x"))
	w.Close()
	return b.Bytes()
}

func TestAPI(t *testing.T) {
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
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	txt := []string{}
	root := t.TempDir()
	srv := &api.Server{Store: db, Plugins: plugins, AllowSignup: true,
		Targets: api.Targets{SourceRoot: root, Resolve: resolve, LookupTXT: func(context.Context, string) ([]string, error) { return txt, nil }}}
	web := httptest.NewServer(srv.Handler())
	defer web.Close()
	newClient := func() client {
		jar, _ := cookiejar.New(nil)
		return client{t, web.URL, &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	}
	a, b := newClient(), newClient()

	a.call("GET", "/api/me", nil, 401)
	req, _ := http.NewRequest("POST", web.URL+"/api/login", bytes.NewReader([]byte(`{}`)))
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 403 {
		t.Fatalf("thiếu header phải 403, được %d", res.StatusCode)
	}
	a.json("POST", "/api/register", map[string]string{"org": "A", "email": "a@example.com", "password": "ngan"}, 400)
	a.json("POST", "/api/register", map[string]string{"org": "A", "email": "a@example.com", "password": "mat-khau-du-dai-1"}, 200)
	b.json("POST", "/api/register", map[string]string{"org": "B", "email": "b@example.com", "password": "mat-khau-du-dai-2"}, 200)
	newClient().json("POST", "/api/login", map[string]string{"email": "a@example.com", "password": "sai-sai-sai-sai"}, 401)
	newClient().json("POST", "/api/login", map[string]string{"email": "a@example.com", "password": "mat-khau-du-dai-1"}, 200)

	// Nhập báo cáo hai lần: cái biến mất được đóng, cái quay lại được mở.
	imp := func(ids ...string) {
		a.json("POST", "/api/import", map[string]any{"target": "dự án x", "tool": "trivy", "sarif": sarif(ids...)}, 200)
	}
	count := func(status string) int {
		return len(a.call("GET", "/api/findings?status="+status, nil, 200).([]any))
	}
	imp("r1", "r2")
	imp("r1")

	// Gom theo loại lỗi, lọc theo tài sản, đổi trạng thái hàng loạt chỉ trong tổ chức của mình.
	groups := a.call("GET", "/api/findings/groups?status=", nil, 200).([]any)
	if len(groups) != 2 || groups[0].(map[string]any)["n"] != float64(1) {
		t.Fatal("phải gom thành 2 nhóm", groups)
	}
	asset := a.call("GET", "/api/targets", nil, 200).([]any)[0].(map[string]any)
	if asset["open"] != float64(1) {
		t.Fatal("đếm theo tài sản sai", asset)
	}
	if n := len(a.call("GET", "/api/findings?target=999999", nil, 200).([]any)); n != 0 {
		t.Fatal("lọc theo tài sản không có tác dụng", n)
	}
	first := a.call("GET", "/api/findings?status=open&rule=r1", nil, 200).([]any)[0].(map[string]any)["id"]
	other := b.json("POST", "/api/findings/status", map[string]any{"ids": []any{first}, "status": "ignored"}, 200).(map[string]any)
	if other["changed"] != float64(0) {
		t.Fatal("tổ chức khác đổi được phát hiện", other)
	}
	a.json("POST", "/api/findings/status", map[string]any{"ids": []any{}, "status": "ignored"}, 400)
	if n := a.json("POST", "/api/findings/status", map[string]any{"ids": []any{first}, "status": "ignored"}, 200).(map[string]any)["changed"]; n != float64(1) {
		t.Fatal("không đổi được", n)
	}
	a.json("POST", "/api/findings/status", map[string]any{"ids": []any{first}, "status": "open"}, 200)

	// Quy tắc ẩn: bắt buộc có lý do, ẩn chứ không xóa, gỡ là hiện lại, tổ chức khác không đụng được.
	assetID := asset["id"]
	a.json("POST", "/api/ignores", map[string]any{"targetId": assetID, "rule": "r1"}, 400)
	a.json("POST", "/api/ignores", map[string]any{"targetId": assetID, "path": "**/*", "reason": "che hết đi"}, 400)
	b.json("POST", "/api/ignores", map[string]any{"targetId": assetID, "rule": "r1", "reason": "của người khác"}, 404)
	made := a.json("POST", "/api/ignores", map[string]any{"targetId": assetID, "rule": "r1", "reason": "báo nhầm đã kiểm"}, 200).(map[string]any)["id"]
	hits := func(status string) int {
		return len(a.call("GET", "/api/findings?rule=r1&status="+status, nil, 200).([]any))
	}
	if hits("open") != 0 || hits("") != 0 || hits("suppressed") != 1 {
		t.Fatal("quy tắc không ẩn", hits("open"), hits("suppressed"))
	}
	imp("r1") // quét lại vẫn ẩn
	if hits("open") != 0 {
		t.Fatal("quét lại làm hiện lại", hits("open"))
	}
	if got := a.call("GET", "/api/targets", nil, 200).([]any)[0].(map[string]any); got["hidden"] != float64(1) {
		t.Fatal("không đếm riêng phần bị ẩn", got)
	}
	ruleURL := fmt.Sprintf("/api/ignores/%.0f", made)
	b.call("DELETE", ruleURL, nil, 404)
	a.call("DELETE", ruleURL, nil, 200)
	if hits("open") != 1 {
		t.Fatal("gỡ quy tắc mà không hiện lại", hits("open"))
	}
	if count("open") != 1 || count("fixed") != 1 {
		t.Fatalf("open=%d fixed=%d", count("open"), count("fixed"))
	}
	imp("r1", "r2")
	if count("open") != 2 || count("fixed") != 0 {
		t.Fatal("phát hiện quay lại phải mở lại")
	}

	summary := func(c client) (total int64) {
		for _, row := range c.call("GET", "/api/findings/summary?status=open", nil, 200).([]any) {
			total += num(row, "n")
		}
		return total
	}
	if summary(a) != 2 || summary(b) != 0 {
		t.Fatal("tóm tắt sai", summary(a), summary(b))
	}

	a.json("POST", "/api/tasks", map[string]any{"targetId": num(a.call("GET", "/api/targets", nil, 200).([]any)[0], "id"), "plugin": "gitleaks"}, 409)

	// Lượt chưa trọn không được đóng phát hiện cũ.
	var taskTarget int64
	if err := db.DB.QueryRow(ctx, `SELECT id FROM targets LIMIT 1`).Scan(&taskTarget); err != nil {
		t.Fatal(err)
	}
	var org int64
	_ = db.DB.QueryRow(ctx, `SELECT org_id FROM targets WHERE id=$1`, taskTarget).Scan(&org)
	if err := db.Complete(ctx, &store.Task{OrgID: org, TargetID: taskTarget, Plugin: "import:trivy"}, nil, "chưa trọn"); err != nil || count("open") != 2 {
		t.Fatal("lượt chưa trọn đã đóng phát hiện", err)
	}

	// Khách B không thấy và không đụng được dữ liệu của A.
	finding := num(a.call("GET", "/api/findings", nil, 200).([]any)[0], "id")
	targetA := num(a.call("GET", "/api/targets", nil, 200).([]any)[0], "id")
	for _, path := range []string{"/api/findings", "/api/targets", "/api/tasks"} {
		if n := len(b.call("GET", path, nil, 200).([]any)); n != 0 {
			t.Fatalf("B thấy %d dòng ở %s", n, path)
		}
	}
	b.json("POST", fmt.Sprintf("/api/findings/%d/status", finding), map[string]string{"status": "ignored"}, 404)
	b.json("POST", "/api/tasks", map[string]any{"targetId": targetA, "plugin": "gitleaks"}, 404)
	b.json("POST", fmt.Sprintf("/api/targets/%d/verify", targetA), nil, 404)

	// Khách không được tạo mục tiêu bằng đường dẫn trên máy chủ.
	a.json("POST", "/api/targets", map[string]string{"kind": "source", "value": "/etc"}, 400)
	a.call("POST", "/api/targets/source?name=xau", archive("../ngoai.txt"), 400)
	a.call("POST", "/api/targets/source?name=ma-nguon", archive("src/a.txt"), 200)

	// Quét chủ động chỉ sau khi xác minh sở hữu.
	id := num(a.json("POST", "/api/targets", map[string]string{"kind": "url", "value": "https://app.example.com"}, 200), "id")
	a.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "nuclei"}, 409)
	a.call("POST", fmt.Sprintf("/api/targets/%d/verify", id), nil, 409)
	for _, g := range a.call("GET", "/api/targets", nil, 200).([]any) {
		if m := g.(map[string]any); m["kind"] == "url" {
			txt = []string{m["token"].(string)}
		} else if m["kind"] == "source" && m["value"] != "" {
			t.Fatal("lộ đường dẫn máy chủ")
		}
	}
	a.call("POST", fmt.Sprintf("/api/targets/%d/verify", id), nil, 200)
	a.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "nuclei"}, 200)

	// Worker chạy tác vụ với công cụ giả, rồi một lượt hỏng.
	output := []byte(`{"template-id":"t","info":{"name":"N","severity":"critical"},"matched-at":"https://app.example.com/x"}`)
	code := 0
	w := worker.Worker{Store: db, Plugins: plugins, Engine: engine.Engine{Resolve: resolve,
		Run: func(context.Context, *plugin.Plugin, string, sandbox.Options) (sandbox.Result, error) {
			return sandbox.Result{Stdout: output, ExitCode: code}, nil
		}}}
	step := func() {
		if busy, err := w.Step(ctx); err != nil || !busy {
			t.Fatal(busy, err)
		}
	}
	step()
	a.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "nuclei"}, 200)
	code = 2
	step()
	tasks := a.call("GET", "/api/tasks", nil, 200).([]any)
	if tasks[0].(map[string]any)["status"] != "failed" || tasks[1].(map[string]any)["status"] != "done" {
		t.Fatal(tasks[:2])
	}
	if count("open") != 3 {
		t.Fatalf("lượt hỏng không được đóng phát hiện cũ: open=%d", count("open"))
	}
	o := a.call("GET", "/api/overview", nil, 200).(map[string]any)
	filtered := a.call("GET", "/api/overview?target=999999&category=sast&severity=high", nil, 200).(map[string]any)
	if filtered["totals"].(map[string]any)["open"] != float64(0) || len(filtered["severity"].([]any)) != 0 {
		t.Fatal("bộ lọc không có tác dụng", filtered)
	}
	open := o["totals"].(map[string]any)["open"]
	for query, want := range map[string]any{"from=2000-01-01T00:00:00Z": open, "to=2000-01-01T00:00:00Z": float64(0), "from=bay-ba": open} {
		got := a.call("GET", "/api/overview?"+query, nil, 200).(map[string]any)["totals"].(map[string]any)["open"]
		rows := a.call("GET", "/api/findings?status=open&"+query, nil, 200).([]any)
		if got != want || (len(rows) == 0) != (want == float64(0)) {
			t.Fatal("lọc ngày sai", query, got, want, len(rows))
		}
	}
	for _, key := range []string{"plugins", "cves", "files"} {
		if _, ok := o[key].([]any); !ok {
			t.Fatal("tổng quan thiếu", key, o)
		}
	}
	if num(o["totals"], "open") != 3 {
		t.Fatal(o["totals"])
	}
	// Nhiều worker: plugin dùng chung cache chỉ chạy một việc một lúc, plugin khác chạy song song.
	for range 4 {
		a.json("POST", "/api/tasks", map[string]any{"targetId": id, "plugin": "nuclei"}, 200)
	}
	var claimed []*store.Task
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			task, err := db.Claim(ctx, []string{"nuclei"})
			if err != nil {
				t.Error(err)
			} else if task != nil {
				mu.Lock()
				claimed = append(claimed, task)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(claimed) != 1 {
		t.Fatalf("plugin độc quyền bị giành %d việc", len(claimed))
	}
	if n, err := db.Claim(ctx, nil); err != nil || n == nil {
		t.Fatal("không độc quyền thì phải lấy được việc thứ hai", err)
	}

	// Việc mất nhịp được trả về hàng đợi.
	if _, err := db.DB.Exec(ctx, `UPDATE tasks SET heartbeat_at=now()-interval '5 minutes' WHERE status='running'`); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.RequeueStale(ctx); err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}

	// Hủy: việc chờ hủy ngay, khách khác không hủy được.
	queued := claimed[0].ID
	b.json("POST", fmt.Sprintf("/api/tasks/%d/cancel", queued), nil, 404)
	a.json("POST", fmt.Sprintf("/api/tasks/%d/cancel", queued), nil, 200)
	a.json("POST", fmt.Sprintf("/api/tasks/%d/cancel", queued), nil, 404)

	// Việc đang chạy: tiến độ được ghi, hủy làm công cụ dừng, phát hiện cũ còn nguyên.
	before := count("open")
	w.Beat = 20 * time.Millisecond
	w.Engine.Run = func(ctx context.Context, _ *plugin.Plugin, _ string, opts sandbox.Options) (sandbox.Result, error) {
		fmt.Fprintf(opts.Stderr, "{\"percent\":\"12\"}\n{\"percent\":\"4")
		fmt.Fprintf(opts.Stderr, "2\"}\n")
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}
	finished := make(chan error, 1)
	go func() { _, err := w.Step(ctx); finished <- err }()
	var running map[string]any
	for range 200 {
		for _, item := range a.call("GET", "/api/tasks", nil, 200).([]any) {
			if m := item.(map[string]any); m["status"] == "running" && m["progress"] == float64(42) {
				running = m
			}
		}
		if running != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if running == nil {
		t.Fatal("không thấy tiến độ 42%")
	}
	a.json("POST", fmt.Sprintf("/api/tasks/%d/cancel", num(running, "id")), nil, 200)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hủy không dừng được công cụ")
	}
	var status string
	if err := db.DB.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, num(running, "id")).Scan(&status); err != nil || status != "canceled" {
		t.Fatal(status, err)
	}
	if count("open") != before {
		t.Fatal("hủy không được đổi phát hiện")
	}

	// Máy chủ tắt giữa chừng: việc quay lại hàng đợi, không thành lỗi.
	shutdown, off := context.WithCancel(ctx)
	w.Engine.Run = func(ctx context.Context, _ *plugin.Plugin, _ string, _ sandbox.Options) (sandbox.Result, error) {
		off()
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}
	if _, err := w.Step(shutdown); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(ctx, `SELECT status FROM tasks WHERE status IN ('queued','running') ORDER BY id LIMIT 1`).Scan(&status); err != nil || status != "queued" {
		t.Fatal(status, err)
	}

	a.json("POST", "/api/logout", nil, 200)
	a.call("GET", "/api/me", nil, 401)
}
