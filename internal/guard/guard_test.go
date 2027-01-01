// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGuard(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host+r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://other.example/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	// Tên "target.example" luôn được nối tới IP đã ghim, không qua DNS.
	proxy := httptest.NewServer(Handler(Policy{Host: "target.example", Ports: []string{port, "80"}, Dial: "127.0.0.1"}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	do := func(method, address, host string) int {
		req, _ := http.NewRequest(method, address, strings.NewReader("x"))
		req.Host = host
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	base := "http://target.example:" + port
	if got := do("GET", base+"/a", ""); got != 200 {
		t.Fatal(got)
	}
	// Tự đặt Host khác thì thành yêu cầu tới máy khác: bị chặn.
	if got := do("GET", base+"/a", "169.254.169.254"); got != 403 {
		t.Fatal(got)
	}
	for _, c := range []struct{ method, address string }{
		{"POST", base + "/x"}, {"DELETE", base + "/x"}, {"GET", "http://other.example/"},
		{"GET", "http://192.168.0.1/admin"}, {"GET", "http://target.example:22/"},
		{"GET", base + "/redir"}, // đi theo chuyển hướng ra ngoài thì bị chặn
	} {
		if got := do(c.method, c.address, ""); got != 403 {
			t.Errorf("%s %s: %d", c.method, c.address, got)
		}
	}
	// CONNECT rồi gửi HTTP thường: không tới được máy đích.
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT target.example:"+port+" HTTP/1.1\r\nHost: x\r\n\r\n")
	reader := bufio.NewReader(conn)
	if line, _ := reader.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatal(line)
	}
	_, _ = io.WriteString(conn, "POST /tunnel HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
	_, _ = io.ReadAll(reader)
	mu.Lock()
	defer mu.Unlock()
	want := "GET target.example:" + port + "/a,GET target.example:" + port + "/redir"
	if got := strings.Join(seen, ","); got != want {
		t.Fatal(got)
	}
}

func TestPublicModeRefusesPrivateAddresses(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("đã tới được địa chỉ nội bộ")
	}))
	defer origin.Close()
	proxy := httptest.NewServer(Handler(Policy{Public: true}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	for _, address := range []string{origin.URL, "http://localhost:" + port, "http://169.254.169.254/latest/meta-data/"} {
		res, err := client.Get(address)
		if err != nil {
			continue
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadGateway {
			t.Error(address, res.StatusCode)
		}
	}
}
