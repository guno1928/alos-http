//go:build linux && amd64

package core

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	r2LoopbackPrefix   = "127.0.0.0/8"
	r2MappedLoopback   = "::ffff:127.0.0.1"
	r2RecordTTLSeconds = 60
	r2OCSPInternalPath = "/internal-admin/action"
	r2OCSPObserveFor   = 2 * time.Second
)

func r2QueryNameAndType(query []byte) (string, uint16) {
	name, end := fpReadDNSName(query, dnsHeaderLen)
	return name, uint16(query[end])<<8 | uint16(query[end+1])
}

func Test_GCR_r2_3_MappedAAAAReachesLoopbackPastAllowAddr(t *testing.T) {
	addr, hits := loopbackOrigin(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	denied := netip.MustParsePrefix(r2LoopbackPrefix)
	mapped := netip.MustParseAddr(r2MappedLoopback).As16()
	directHost := "direct." + fpFixHostName(t)
	mappedHost := "mapped." + fpFixHostName(t)
	t.Cleanup(func() {
		fpDNSCache.Delete(directHost)
		fpDNSCache.Delete(mappedHost)
	})
	fpFixStartDNS(t, func(s *fpFixDNSServer, query []byte, from *net.UDPAddr) {
		name, qtype := r2QueryNameAndType(query)
		switch {
		case name == directHost && qtype == dnsTypeA:
			s.reply(from, fpFixDNSReply(query, 0, fpFixARecord([4]byte{127, 0, 0, 1})))
		case name == mappedHost && qtype == dnsTypeAAAA:
			s.reply(from, fpFixDNSReply(query, 0, dnsRecord(dnsTypeAAAA, r2RecordTTLSeconds, mapped[:])))
		default:
			s.reply(from, fpFixDNSReply(query, 0))
		}
	})
	client, err := NewUpstreamClient(UpstreamConfig{Loops: 1, AllowAddr: func(ip netip.Addr) bool { return !denied.Contains(ip) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)

	_, directErr := client.Do(&UpstreamRequest{Scheme: "http", Authority: directHost + ":" + port, Method: "GET", Path: "/"})
	t.Logf("control, A 127.0.0.1: err=%v origin hits=%d", directErr, hits.Load())
	if !errors.Is(directErr, ErrUpstreamDialBlocked) || hits.Load() != 0 {
		t.Fatalf("control failed: the plain A answer must be refused by AllowAddr, got err=%v hits=%d", directErr, hits.Load())
	}

	resp, mappedErr := client.Do(&UpstreamRequest{Scheme: "http", Authority: mappedHost + ":" + port, Method: "GET", Path: "/"})
	status := -1
	if resp != nil {
		status = resp.Status
	}
	t.Logf("attack, AAAA %s: status=%d err=%v origin hits=%d", r2MappedLoopback, status, mappedErr, hits.Load())
	if hits.Load() != 0 {
		t.Errorf("AAAA %s resolved a hostname to 127.0.0.1 and AllowAddr (denying %s) was bypassed: the loopback origin was reached %d time(s)", r2MappedLoopback, r2LoopbackPrefix, hits.Load())
	}
}

func Test_GCR_r2_3_OCSPStaplerPostsToInternalURLViaRedirect(t *testing.T) {
	f := newOCSPFixture(t, true)
	var internalHits atomic.Int64
	var internalMethod atomic.Value
	var internalBodyLen atomic.Int64
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		internalMethod.Store(r.Method + " " + r.URL.Path)
		internalBodyLen.Store(int64(len(body)))
		internalHits.Add(1)
	}))
	t.Cleanup(internal.Close)
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+r2OCSPInternalPath, http.StatusTemporaryRedirect)
	})
	certFile, keyFile := f.writeFiles(t)
	newTestServer(t, testServerOptions{TLS: true, Config: func(c *Config) {
		c.Certs = []CertConfig{{Domain: ocspTestDomain, Source: CertManual, CertFile: certFile, KeyFile: keyFile}}
	}})
	deadline := turbo.Deadline(r2OCSPObserveFor)
	for turbo.Until(deadline) > 0 && internalHits.Load() == 0 {
		turbo.Sleep(harnessPollInterval)
	}
	method, _ := internalMethod.Load().(string)
	t.Logf("internal listener %s: hits=%d request=%q body bytes=%d", internal.Listener.Addr(), internalHits.Load(), method, internalBodyLen.Load())
	if internalHits.Load() > 0 {
		t.Errorf("OCSP stapler followed the AIA responder's 307 to an internal address and POSTed %d bytes to %s", internalBodyLen.Load(), method)
	}
}
