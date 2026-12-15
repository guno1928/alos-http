//go:build linux && amd64

package core

import (
	"io"
	"net"
	"testing"
)

func Test_GCR_g1a_2_ACMENodeBreaksLocalHTTP01(t *testing.T) {
	stub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	stubHit := make(chan struct{}, 8)
	go func() {
		for {
			c, err := stub.Accept()
			if err != nil {
				return
			}
			stubHit <- struct{}{}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				c.Read(buf)
				io.WriteString(c, "HTTP/1.1 418 Teapot\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}()
		}
	}()

	s := New(Config{Addr: ":8443", HTTPAddr: "-", LogRequests: false})
	ai := newACMEIntegration(ACMEConfig{CacheDir: t.TempDir(), ACMENode: "http://" + stub.Addr().String() + "/directory"}, s)
	if ai == nil {
		t.Fatal("no integration")
	}
	s.replaceACME(ai)
	ai.challenges.Store("example.test", &acmeChallenge{token: "tok", auth: "tok.keyauth"})

	resp := redirectFor(t, s, "GET /.well-known/acme-challenge/tok HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("pending HTTP-01 challenge not served locally: status %d (request was proxied to the ACME directory host: %v)", resp.StatusCode, len(stubHit) > 0)
	}
}
