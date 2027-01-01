// SPDX-License-Identifier: AGPL-3.0-only

// Package guard là proxy gác cổng cho công cụ quét chủ động. Container quét
// nằm trong mạng kín và chỉ ra ngoài được qua đây, tới đúng một máy chủ.
package guard

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/maiductuan/crewduva-scan/internal/target"
)

// Policy: chỉ Host ở một trong Ports, và luôn nối tới Dial (IP đã kiểm trước),
// nên DNS đổi giữa chừng hay chuyển hướng đi nơi khác đều vô hiệu.
type Policy struct {
	Host  string
	Ports []string
	Dial  string
	// Public: cho mọi máy chủ nhưng chỉ địa chỉ công khai, kiểm ngay lúc nối.
	// Dùng cho việc kéo image, nơi registry được chuyển hướng tùy ý.
	Public bool
}

// unreachable: chỉ lỗi không nối được mới tính. Một yêu cầu chậm bị công cụ bỏ
// ngang không có nghĩa là mục tiêu sập.
func unreachable(r *http.Request, err error) bool {
	var op *net.OpError
	return r.Context().Err() == nil && errors.As(err, &op) && op.Op == "dial"
}

// UpstreamFailed đánh dấu trong nhật ký rằng không tới được máy đích, để lượt
// quét không bị coi là trọn vẹn.
const UpstreamFailed = "guard-upstream-failed"

func (p Policy) allows(hostport, defaultPort string) (string, bool) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), defaultPort
	}
	if p.Public {
		return port, true
	}
	ok := strings.EqualFold(strings.TrimSuffix(host, "."), p.Host) && slices.Contains(p.Ports, port)
	return port, ok
}

func Handler(p Policy) http.Handler {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	if p.Public {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			if !target.PublicAddress(address) {
				log.Printf("chặn địa chỉ không công khai %s", address)
				return errors.New("địa chỉ không công khai")
			}
			return nil
		}
	}
	// Đích thật để nối: IP đã ghim, hoặc tên máy do công cụ hỏi (chế độ public).
	address := func(hostport, port string) string {
		if !p.Public {
			return net.JoinHostPort(p.Dial, port)
		}
		host, _, err := net.SplitHostPort(hostport)
		if err != nil {
			host = strings.Trim(hostport, "[]")
		}
		return net.JoinHostPort(host, port)
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   20,
		DisableCompression:    true,
	}
	deny := func(w http.ResponseWriter, r *http.Request) {
		log.Printf("chặn %s %s", r.Method, r.Host)
		http.Error(w, "bị chặn bởi Crewduva Scan", http.StatusForbidden)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			port, ok := p.allows(r.Host, "443")
			if !ok || port == "80" {
				deny(w, r)
				return
			}
			tunnel(w, r, dialer, address(r.Host, port))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			deny(w, r)
			return
		}
		port, ok := p.allows(r.URL.Host, "80")
		if r.URL.Scheme != "http" || !ok {
			deny(w, r)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		out.Host = r.URL.Host // bỏ header Host do mẫu quét tự đặt
		out.URL.Host = address(r.URL.Host, port)
		out.Body, out.ContentLength = nil, 0
		for _, h := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Upgrade", "Te", "Trailer", "Transfer-Encoding"} {
			out.Header.Del(h)
		}
		res, err := transport.RoundTrip(out)
		if err != nil {
			if unreachable(r, err) {
				log.Print(UpstreamFailed)
			}
			http.Error(w, "không tới được mục tiêu", http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	})
}

// tunnel chỉ chuyển TLS: byte đầu phải là ClientHello, để không ai dùng CONNECT
// gửi HTTP thường (và POST) vòng qua bước kiểm phương thức.
func tunnel(w http.ResponseWriter, r *http.Request, dialer *net.Dialer, address string) {
	upstream, err := dialer.DialContext(r.Context(), "tcp", address)
	if err != nil {
		if unreachable(r, err) {
			log.Print(UpstreamFailed)
		}
		http.Error(w, "không tới được mục tiêu", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	deadline := time.Now().Add(5 * time.Minute)
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	reader := bufio.NewReader(buffered.Reader)
	if first, err := reader.Peek(1); err != nil || first[0] != 0x16 {
		log.Printf("chặn đường hầm không phải TLS tới %s", r.Host)
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, reader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
}
