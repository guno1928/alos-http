//go:build linux && amd64

package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func Test_GCR_g2b_3_StaticEscapeProbes(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "a.txt"), []byte("A-FILE"), 0o600)
	_ = os.WriteFile(filepath.Join(root, ".secret"), []byte("HIDDEN"), 0o600)
	_ = os.Symlink("/etc", filepath.Join(root, "link"))
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/s/*filepath", Static("/s", StaticConfig{Root: root, CacheTTL: -1}))
	}})
	probes := []string{"/s//etc/hostname", "/s///etc/hostname", "/s/link/hostname", "/s/%2e%2e/%2e%2e/etc/hostname", "/s/%2esecret", "/s/.%2fsecret", "/s/a.txt/../.secret", "/s/%5c..%5c.secret", "/s/a.txt%00", "/s//a.txt", "/s/a.txt/"}
	for _, p := range probes {
		resp, body := ts.rawH1(t, "GET "+p+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		s := string(body)
		leaked := strings.Contains(s, "HIDDEN") || (strings.Contains(p, "etc") && resp.StatusCode == 200)
		t.Logf("%-40s -> %d %q leaked=%v", p, resp.StatusCode, s, leaked)
		if leaked {
			t.Errorf("escape via %s", p)
		}
	}
}
