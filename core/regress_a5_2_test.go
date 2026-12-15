//go:build linux && amd64

package core

import (
	"net/netip"
	"testing"
)

func gcrA5DNSAnswer(id uint16, host string, qtype uint16, rdata []byte) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	var name []byte
	for _, label := range []string{"x", "test"} {
		name = append(name, byte(len(label)))
		name = append(name, label...)
	}
	name = append(name, 0)
	b = append(b, name...)
	b = append(b, byte(qtype>>8), byte(qtype), 0, 1)
	b = append(b, 0xC0, 12, byte(qtype>>8), byte(qtype), 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
	return append(b, rdata...)
}

func Test_GCR_a5_2_DNSAAAAv4MappedNotNormalised(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:10.1.2.3").As16()
	resp := gcrA5DNSAnswer(0x1234, "x.test", dnsTypeAAAA, mapped[:])
	addr, _, err := fpParseDNSResponse(resp, 0x1234, dnsTypeAAAA, "x.test")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	t.Logf("AAAA answer ::ffff:10.1.2.3 parsed as %v Is4=%v Is4In6=%v", addr, addr.Is4(), addr.Is4In6())
	if addr.Is4In6() {
		t.Errorf("DNS AAAA answer returned unmapped-IPv4-in-IPv6 %v to the AllowAddr guard; literals are Unmap()ed (parseUpstreamIP) but DNS answers are not", addr)
	}
	prefix := netip.MustParsePrefix("10.0.0.0/8")
	if prefix.Contains(addr) {
		t.Logf("prefix guard sees it")
	} else {
		t.Errorf("Prefix(10.0.0.0/8).Contains(%v) == false: a prefix based AllowAddr denylist is bypassed", addr)
	}
}
