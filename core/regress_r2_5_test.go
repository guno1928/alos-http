//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	r2StrayResponse   = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\n\r\nPOISON"
	r2SecondBody      = "second"
	r2StrayDelay      = 30 * time.Millisecond
	r2SecondRequestAt = 100 * time.Millisecond
	r2InternalAction  = "POST /internal/admin/delete?all=1"
)

func Test_GCR_r2_5_ChainSSRFBypassSmuggle(t *testing.T) {
	internal := r2NewCaptureOrigin(t)
	_, port, err := net.SplitHostPort(internal.addr())
	if err != nil {
		t.Fatal(err)
	}
	denied := netip.MustParsePrefix(r2LoopbackPrefix)
	mapped := netip.MustParseAddr(r2MappedLoopback).As16()
	mappedHost := "chain." + fpFixHostName(t)
	t.Cleanup(func() { fpDNSCache.Delete(mappedHost) })
	fpFixStartDNS(t, func(s *fpFixDNSServer, query []byte, from *net.UDPAddr) {
		name, qtype := r2QueryNameAndType(query)
		if name == mappedHost && qtype == dnsTypeAAAA {
			s.reply(from, fpFixDNSReply(query, 0, dnsRecord(dnsTypeAAAA, r2RecordTTLSeconds, mapped[:])))
			return
		}
		s.reply(from, fpFixDNSReply(query, 0))
	})
	client, err := NewUpstreamClient(UpstreamConfig{Loops: 1, AllowAddr: func(ip netip.Addr) bool { return !denied.Contains(ip) }})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	attackerPath := "/public HTTP/1.1\r\nHost: x\r\n\r\n" + r2InternalAction + " HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\nGET /"
	_, doErr := client.Do(&UpstreamRequest{Scheme: "http", Authority: mappedHost + ":" + port, Method: "GET", Path: attackerPath})
	seen := internal.captured()
	t.Logf("Do err=%v; loopback service received %q", doErr, seen)
	if strings.Contains(seen, "\r\n"+r2InternalAction) {
		t.Errorf("fetch of an attacker URL reached 127.0.0.1 past AllowAddr(deny %s) and delivered a second, attacker-written request %q", r2LoopbackPrefix, r2InternalAction)
	}
}

type r2FramingCase struct {
	name     string
	response string
	delayed  string
}

func Test_GCR_r2_5_LenientUpstreamFramingPooledConnection(t *testing.T) {
	cases := []r2FramingCase{
		{name: "content-length-plus", response: "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello" + r2StrayResponse},
		{name: "bare-lf-chunks", response: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n" + r2StrayResponse},
		{name: "cl-and-te", response: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + r2StrayResponse},
		{name: "same-write-stray", response: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" + r2StrayResponse},
		{name: "delayed-stray", response: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", delayed: r2StrayResponse},
	}
	for _, tc := range cases {
		var requests atomic.Int64
		accepted := &atomic.Int64{}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func(tc r2FramingCase) {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				accepted.Add(1)
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					for {
						for {
							line, rerr := br.ReadString('\n')
							if rerr != nil {
								return
							}
							if line == "\r\n" {
								break
							}
						}
						if requests.Add(1) == 1 {
							_, _ = io.WriteString(c, tc.response)
							if tc.delayed != "" {
								time.Sleep(r2StrayDelay)
								_, _ = io.WriteString(c, tc.delayed)
							}
							continue
						}
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"+r2SecondBody)
					}
				}(c)
			}
		}(tc)

		ts := newTestServer(t, testServerOptions{
			Setup: func(s *Server) {
				s.AddProxyDomain(DomainConfig{
					Domain:   r2CacheDomain,
					Backends: []BackendConfig{{Addr: ln.Addr().String()}},
				})
			},
		})
		firstWire := r2RawExchange(t, ts, "GET /one HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\nConnection: close\r\n\r\n")
		time.Sleep(r2SecondRequestAt)
		secondWire := r2RawExchange(t, ts, "GET /two HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\nConnection: close\r\n\r\n")
		t.Logf("%s: first wire=%q", tc.name, firstWire)
		t.Logf("%s: second wire=%q backend conns=%d requests=%d", tc.name, secondWire, accepted.Load(), requests.Load())
		if strings.Contains(secondWire, "POISON") || !strings.Contains(secondWire, r2SecondBody) {
			t.Errorf("%s: the second client did not receive its own response %q", tc.name, r2SecondBody)
		}
	}
}

func r2RawExchange(t *testing.T, ts *testServer, raw string) string {
	t.Helper()
	c := ts.dial(t)
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	wire, _ := io.ReadAll(c)
	return string(wire)
}
