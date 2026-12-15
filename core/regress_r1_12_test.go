//go:build linux && amd64

package core

import (
	"bytes"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_12_MultipartHeaderLinesAmplifyLiveMemoryEightFold(t *testing.T) {
	const clients = 12
	const headerLinesPerPart = 2000
	const bodyCeiling = 1_900_000
	var parsed atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.POST("/up", func(req *Request, resp *Response) {
			resp.EnsureStreamWriter()
			_, _ = req.FormFile("f")
			parsed.Add(1)
			<-release
			resp.String("ok")
		})
	}})
	t.Cleanup(func() { once.Do(func() { close(release) }) })

	part := []byte("--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n")
	part = append(part, bytes.Repeat([]byte("a:\r\n"), headerLinesPerPart)...)
	part = append(part, "a:\r\n\r\nx\r\n"...)
	var body bytes.Buffer
	for body.Len()+len(part) < bodyCeiling {
		body.Write(part)
	}
	body.WriteString("--B--\r\n")
	head := "POST /up HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: " + strconv.Itoa(body.Len()) + "\r\n\r\n"

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	conns := make([]net.Conn, 0, clients)
	for i := 0; i < clients; i++ {
		c := ts.dial(t)
		conns = append(conns, c)
		go func() {
			_, _ = io.WriteString(c, head)
			_, _ = c.Write(body.Bytes())
		}()
	}
	for deadline := turbo.Deadline(8 * 1e9); turbo.Until(deadline) > 0 && parsed.Load() != clients; {
		turbo.Sleep(15 * 1e6)
	}
	if parsed.Load() != clients {
		for i, c := range conns {
			_ = c.SetReadDeadline(wallDeadline(150 * 1e6))
			buf := make([]byte, 120)
			n, err := c.Read(buf)
			t.Logf("conn %d: read %d bytes %q err=%v", i, n, buf[:n], err)
		}
		t.Fatalf("only %d of %d uploads reached the handler", parsed.Load(), clients)
	}
	runtime.GC()
	var during runtime.MemStats
	runtime.ReadMemStats(&during)
	live := int64(during.HeapAlloc) - int64(before.HeapAlloc)
	inFlight := int64(clients) * int64(body.Len())
	t.Logf("%d concurrent multipart uploads of %d bytes each (%d in flight): live heap %d bytes (%.1fx)", clients, body.Len(), inFlight, live, float64(live)/float64(inFlight))
	if live > 4*inFlight {
		t.Fatalf("live heap %d bytes is %.1fx the %d request bytes in flight", live, float64(live)/float64(inFlight), inFlight)
	}
}
