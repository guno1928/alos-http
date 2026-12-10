//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	pipelinePadBody     = 8 << 10
	pipelineRequests    = 4000
	pipelineSettle      = 300 * time.Millisecond
	pipelineReadTimeout = 20 * time.Second
)

func TestH1PipelinePausesForUnreadOutputAndResumes(t *testing.T) {
	pad := bytes.Repeat([]byte{'p'}, pipelinePadBody)
	for _, tlsMode := range []bool{false, true} {
		name := "plain"
		if tlsMode {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			var served atomic.Int64
			ts := newTestServer(t, testServerOptions{TLS: tlsMode, Routes: func(r *Router) {
				r.GET("/pad", func(req *Request, resp *Response) {
					served.Add(1)
					resp.Status(200).Bytes(pad)
				})
			}})
			c := ts.dial(t)
			_ = c.SetDeadline(wallDeadline(pipelineReadTimeout))
			burst := strings.Repeat("GET /pad HTTP/1.1\r\nHost: harness.test\r\n\r\n", pipelineRequests)
			writeErr := make(chan error, 1)
			go func() {
				_, err := io.WriteString(c, burst)
				writeErr <- err
			}()

			var plateau int64
			proxyFixEventually(t, "server stops serving a client that is not reading", func() bool {
				before := served.Load()
				time.Sleep(pipelineSettle)
				plateau = served.Load()
				return before > 0 && before == plateau
			})
			if plateau >= pipelineRequests {
				t.Fatalf("server answered all %d pipelined requests while the client read nothing", pipelineRequests)
			}

			br := bufio.NewReaderSize(c, 64<<10)
			for i := range pipelineRequests {
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("response %d of %d: %v (served=%d, paused at %d)", i, pipelineRequests, err, served.Load(), plateau)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || n != pipelinePadBody {
					t.Fatalf("response %d: status=%d body=%d err=%v", i, resp.StatusCode, n, err)
				}
			}
			if err := <-writeErr; err != nil {
				t.Fatalf("pipelined write: %v", err)
			}
			if got := served.Load(); got != pipelineRequests {
				t.Fatalf("served=%d want %d", got, pipelineRequests)
			}
		})
	}
}

func TestH1PipelineSmallResponsesAllArriveInOrder(t *testing.T) {
	const requests = 6000
	for _, tlsMode := range []bool{false, true} {
		name := "plain"
		if tlsMode {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			var seq atomic.Int64
			ts := newTestServer(t, testServerOptions{TLS: tlsMode, Routes: func(r *Router) {
				r.GET("/n", func(req *Request, resp *Response) {
					resp.Status(200).String(strings.Repeat("x", int(seq.Add(1)%97)+1))
				})
			}})
			c := ts.dial(t)
			_ = c.SetDeadline(wallDeadline(pipelineReadTimeout))
			go func() {
				_, _ = io.WriteString(c, strings.Repeat("GET /n HTTP/1.1\r\nHost: harness.test\r\n\r\n", requests))
			}()
			br := bufio.NewReader(c)
			for i := 1; i <= requests; i++ {
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("response %d: %v", i, err)
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if want := int64(i%97) + 1; n != want {
					t.Fatalf("response %d has %d body bytes, want %d: responses out of order or lost", i, n, want)
				}
			}
		})
	}
}
