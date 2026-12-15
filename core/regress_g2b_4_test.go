//go:build linux && amd64

package core

import "testing"

func Test_GCR_g2b_4_NegativeStatusWritesRawByte(t *testing.T) {
	for _, code := range []int{-38, -35} {
		line := string(appendStatusLine(nil, code))
		for i := 0; i < len(line)-2; i++ {
			if line[i] == '\r' && line[i+1] != '\n' || line[i] == '\n' {
				t.Fatalf("status %d produced a stray CR/LF byte inside the status line: %q", code, line)
			}
		}
	}
}

func Test_GCR_g2b_4_IsValidIPAcceptsNonIPs(t *testing.T) {
	for _, s := range []string{"999.999.999.999", "::::", "1:2:3:4:5:6:7:8:9:a:b:c:d", "fffff::1", "1.2.3.4.5"} {
		if isValidIP(s) {
			t.Errorf("isValidIP(%q) = true, but it is not an IP address", s)
		}
	}
}
