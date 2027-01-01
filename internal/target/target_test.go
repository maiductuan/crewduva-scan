// SPDX-License-Identifier: AGPL-3.0-only

package target

import (
	"context"
	"net/netip"
	"testing"
)

func fake(ip string) Resolver {
	return func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ip)}, nil }
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:10.0.0.1", "0.0.0.0"} {
		if _, err := Check(ctx, "domain", "a.example.com", fake(ip)); err == nil {
			t.Errorf("phải từ chối %s", ip)
		}
	}
	bad := map[string][]string{
		"domain": {"localhost", "127.0.0.1", "-d.com", "a.com;rm"},
		"url":    {"file:///etc/passwd", "http://user:pw@a.example.com", "http://127.0.0.1", "gopher://a.example.com"},
		"image":  {"--privileged", "a b"},
		"source": {"/", "/khong-co"},
	}
	for kind, values := range bad {
		for _, v := range values {
			if _, err := Check(ctx, kind, v, fake("93.184.216.34")); err == nil {
				t.Errorf("%s %q phải bị từ chối", kind, v)
			}
		}
	}
	if got, err := Check(ctx, "domain", "Example.COM.", fake("93.184.216.34")); err != nil || got != "example.com" {
		t.Errorf("got %q %v", got, err)
	}
}
