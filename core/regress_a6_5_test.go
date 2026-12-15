//go:build linux && amd64

package core

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func Test_GCR_a6_5_StaticDetachedSendKeepsAliveAfterShortBody(t *testing.T) {
	rig := newPerfCoreFDRig(t, perfCoreStaticLongTTL)
	c, br := rig.conn(t)
	if resp, _ := rig.get(t, c, br, "/s/big.bin", ""); resp.StatusCode != 200 {
		t.Fatalf("warm: %d", resp.StatusCode)
	}
	if err := os.Truncate(filepath.Join(rig.root, "big.bin"), 1000); err != nil {
		t.Fatal(err)
	}
	writeAll(t, c, "GET /s/big.bin HTTP/1.1\r\nHost: "+rig.ts.domain+"\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	got, err := io.ReadAll(br)
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("server sent %d bytes (head + 1000-byte body for a longer declared Content-Length) and then kept the connection open for reuse: %v", len(got), err)
	}
	t.Logf("server closed the connection after %d bytes, err=%v", len(got), err)
}
