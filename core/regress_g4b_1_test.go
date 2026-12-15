//go:build linux && amd64

package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

const gcrG4b1Timeout = 2 * time.Second

func gcrG4b1Cert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func gcrG4b1Backend(t *testing.T, sendCloseNotify bool) string {
	t.Helper()
	cert := gcrG4b1Cert(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
				_ = tc.SetDeadline(time.Now().Add(gcrG4b1Timeout))
				buf := make([]byte, 4096)
				if _, rerr := tc.Read(buf); rerr != nil {
					_ = raw.Close()
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello"))
				if sendCloseNotify {
					_ = tc.Close()
					return
				}
				_ = raw.Close()
			}(raw)
		}
	}()
	return ln.Addr().String()
}

func gcrG4b1Do(t *testing.T, addr string) (string, error) {
	t.Helper()
	c, err := fpNew(fpConfig{Loops: 1, RequestTimeout: gcrG4b1Timeout})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	resp, err := c.Do(&fpRequest{Scheme: "https", Authority: addr, Method: "GET", Path: "/", SkipVerify: true})
	if err != nil {
		return "", err
	}
	return string(resp.Body), nil
}

func Test_GCR_g4b_1_TLSCloseNotifyAfterEOFDelimitedBodyIsAnError(t *testing.T) {
	addr := gcrG4b1Backend(t, true)
	body, err := gcrG4b1Do(t, addr)
	if err != nil || body != "hello" {
		t.Fatalf("clean TLS close (close_notify) after EOF-delimited body: body=%q err=%v, want body=hello err=nil", body, err)
	}
}

func Test_GCR_g4b_1_TLSTruncationWithoutCloseNotifyAccepted(t *testing.T) {
	addr := gcrG4b1Backend(t, false)
	body, err := gcrG4b1Do(t, addr)
	if err == nil {
		t.Fatalf("TCP FIN without close_notify accepted as a complete EOF-delimited response: body=%q", body)
	}
}
