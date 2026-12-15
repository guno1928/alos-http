//go:build linux && amd64

package core

import (
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	r2TLSRecordPayload   = 16384
	r2HostileConns       = 6
	r2HostileBytesPerOne = 12 << 20
	r2HeapGrowthLimit    = 16 << 20
	r2HostileHoldFor     = 2500 * time.Millisecond
	r2CertificateType    = 0x0b
	r2HugeHandshakeLen   = 0xFFFF00
	r2TLSHandshakeRec    = 0x16
	r2ServerHelloType    = 0x02
	r2SuiteECDHERSAGCM   = 0xc02f
)

func r2TLSRecord(payload []byte) []byte {
	rec := []byte{r2TLSHandshakeRec, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}
	return append(rec, payload...)
}

func r2HostileServerHello() []byte {
	random := make([]byte, 32)
	for i := range random {
		random[i] = byte(i + 1)
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00, byte(r2SuiteECDHERSAGCM>>8), byte(r2SuiteECDHERSAGCM&0xff), 0x00)
	msg := []byte{r2ServerHelloType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return r2TLSRecord(append(msg, body...))
}

func r2HostileTLSOrigin(t *testing.T, sent *atomic.Int64, hold <-chan struct{}) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var head [5]byte
				if _, err := io.ReadFull(c, head[:]); err != nil {
					return
				}
				hello := make([]byte, int(head[3])<<8|int(head[4]))
				if _, err := io.ReadFull(c, hello); err != nil {
					return
				}
				if _, err := c.Write(r2HostileServerHello()); err != nil {
					return
				}
				first := make([]byte, r2TLSRecordPayload)
				copy(first, []byte{r2CertificateType, byte(r2HugeHandshakeLen >> 16), byte((r2HugeHandshakeLen >> 8) & 0xff), byte(r2HugeHandshakeLen & 0xff)})
				filler := make([]byte, r2TLSRecordPayload)
				payload := first
				for written := 0; written < r2HostileBytesPerOne; written += r2TLSRecordPayload {
					if _, err := c.Write(r2TLSRecord(payload)); err != nil {
						return
					}
					sent.Add(r2TLSRecordPayload)
					payload = filler
				}
				<-hold
			}(c)
		}
	}()
	return ln.Addr().String()
}

func Test_GCR_r2_10_HostileTLSOriginMakesEdgeBufferHandshakeMessages(t *testing.T) {
	var sent atomic.Int64
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	originAddr := r2HostileTLSOrigin(t, &sent, hold)
	ts := newTestServer(t, testServerOptions{
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{
				Domain:   r2CacheDomain,
				Backends: []BackendConfig{{Addr: originAddr, TLS: true}},
			})
		},
	})
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	for i := 0; i < r2HostileConns; i++ {
		c := ts.dial(t)
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\n\r\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	want := int64(r2HostileConns) * r2HostileBytesPerOne
	deadline := turbo.Deadline(r2HostileHoldFor)
	for turbo.Until(deadline) > 0 && sent.Load() < want {
		turbo.Sleep(harnessPollInterval)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("hostile origin streamed %d bytes of one never-finishing Certificate message over %d connections; live heap grew %d bytes (limit %d)", sent.Load(), r2HostileConns, grown, r2HeapGrowthLimit)
	if grown > r2HeapGrowthLimit {
		t.Errorf("outbound TLS handshake message is not size-capped: live heap grew %d bytes", grown)
	}
}
