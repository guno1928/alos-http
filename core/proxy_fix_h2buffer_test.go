//go:build linux && amd64

package core

import (
	"bytes"
	"strconv"
	"testing"
)

const proxyFixHeldDeclaredLen = 32 << 20

func proxyFixH2BufferServer(t *testing.T) (*Server, string, func()) {
	t.Helper()
	release := make(chan struct{})
	o := proxyFixShapedOrigin(t, release)
	srv, addr := proxyFixStart(t, Config{}, proxyFixSingleBackend(o.addr()), nil)
	var released bool
	releaseAll := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(releaseAll)
	return srv, addr, releaseAll
}

func proxyFixSendH2(t *testing.T, c *proxyFixH2Conn, paths ...string) {
	t.Helper()
	for i, p := range paths {
		if _, err := c.Write(proxyFixH2Request(uint32(2*i+1), "GET", proxyFixDomain, p)); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
}

func TestProxyFixH2LargeRepliesDoNotWaitForEachOther(t *testing.T) {
	_, addr, _ := proxyFixH2BufferServer(t)
	c := proxyFixH2cDial(t, addr)
	defer c.Close()
	held := "/hold/" + strconv.Itoa(proxyFixHeldDeclaredLen)
	proxyFixSendH2(t, c, held, held, held, held, "/cl/100")
	if r := c.collect(t, 1)[9]; r == nil || r.status != "200" || len(r.body) != 100 {
		t.Fatalf("small reply beside four pending %d-byte bodies: %+v", proxyFixHeldDeclaredLen, r)
	}
}

func TestProxyFixH2LargeBodiesDeliveredIntact(t *testing.T) {
	_, addr, _ := proxyFixH2BufferServer(t)
	c := proxyFixH2cDial(t, addr)
	defer c.Close()
	sizes := []int{100, 200 << 10, 300 << 10, 1 << 20}
	var paths []string
	for _, n := range sizes {
		paths = append(paths, "/chunked/"+strconv.Itoa(n), "/cl/"+strconv.Itoa(n))
	}
	proxyFixSendH2(t, c, paths...)
	got := c.collect(t, len(paths))
	for i, p := range paths {
		r := got[uint32(2*i+1)]
		want := sizes[i/2]
		if r == nil || r.status != "200" || !bytes.Equal(r.body, proxyFixPattern(want)) {
			status, n := "", 0
			if r != nil {
				status, n = r.status, len(r.body)
			}
			t.Fatalf("%s: status %q with %d body bytes, want 200 with %d intact bytes", p, status, n, want)
		}
	}
}

func TestProxyFixH2BackendReleasedWhenClientLeaves(t *testing.T) {
	srv, addr, _ := proxyFixH2BufferServer(t)
	c := proxyFixH2cDial(t, addr)
	proxyFixSendH2(t, c, "/hold/1048576", "/cl/100")
	c.collect(t, 1)
	_ = c.Close()
	proxyFixAssertConnsDrain(t, srv, "h2 client left with pending bodies")
}
