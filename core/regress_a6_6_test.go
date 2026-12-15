//go:build linux && amd64

package core

import "testing"

func Test_GCR_a6_6_DNSAnswerIPv4MappedNotUnmapped(t *testing.T) {
	const host = "x.test"
	msg := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	msg = append(msg, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 28, 0, 1)
	msg = append(msg, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
	msg = append(msg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5)
	addr, _, err := fpParseDNSResponse(msg, 0x1234, 28, host)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	t.Logf("resolved %v Is4In6=%v Is4=%v", addr, addr.Is4In6(), addr.Is4())
	if addr.Is4In6() {
		t.Fatalf("AAAA answer %v reaches AllowAddr/dial as an IPv4-mapped IPv6 address, so prefix lists written for IPv4 (10.0.0.0/8) do not match it", addr)
	}
}
