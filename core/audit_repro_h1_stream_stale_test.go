//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	auditStaleConns       = 8
	auditSecretMarker     = "SECRET-TOKEN-OF-ANOTHER-USER;"
	auditSecretChunkBytes = 64 << 10
	auditSecretChunks     = 1024
	auditLeakReadWindow   = 300 * time.Millisecond
)

func auditReadFor(c net.Conn, window time.Duration) []byte {
	_ = c.SetReadDeadline(wallDeadline(window))
	var got bytes.Buffer
	_, _ = io.Copy(&got, c)
	return got.Bytes()
}

func TestAuditH1StreamWriterReleasedWhileConnStillReferencesIt(t *testing.T) {
	var secretWritten atomic.Int64
	secretChunk := []byte(strings.Repeat(auditSecretMarker, auditSecretChunkBytes/len(auditSecretMarker)))
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/early-return", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			if sw != nil {
				defer sw.Close()
			}
			resp.Status(400).String("validation failed")
		})
		r.GET("/ping", func(req *Request, resp *Response) { resp.Status(200).String("pong") })
		r.GET("/secret", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			if sw == nil {
				return
			}
			_ = sw.WriteHeader(200, nil, "text/plain")
			resp.SetStreamer(sw)
			for range auditSecretChunks {
				if sw.WriteChunk(secretChunk) != nil {
					break
				}
				secretWritten.Add(int64(len(secretChunk)))
			}
			_ = sw.Close()
		})
	}})

	attackers := make([]net.Conn, auditStaleConns)
	for i := range attackers {
		c := ts.dial(t)
		attackers[i] = c
		if _, err := io.WriteString(c, "GET /early-return HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, body := readH1Response(t, bufio.NewReader(c), "GET")
		if resp.StatusCode != 400 || string(body) != "validation failed" {
			t.Fatalf("setup request %d: status=%d body=%q", i, resp.StatusCode, body)
		}
	}

	victim := ts.dial(t)
	if _, err := io.WriteString(victim, "GET /secret HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if stalledAt := plateauOf(secretWritten.Load, int64(auditSecretChunks*auditSecretChunkBytes)); stalledAt == 0 {
		t.Fatal("the victim stream never started")
	}

	for i, c := range attackers {
		_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
		if _, err := io.WriteString(c, "GET /ping HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		got := auditReadFor(c, auditLeakReadWindow)
		if bytes.Contains(got, []byte(auditSecretMarker)) {
			t.Fatalf("connection %d asked for /ping and received %d bytes that include another connection's streamed response", i, len(got))
		}
	}
}
