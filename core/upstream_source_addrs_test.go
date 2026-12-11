//go:build linux && amd64

package core

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

const sourceSpreadRequests = 40

type sourceRecorder struct {
	mu   sync.Mutex
	seen map[string]int
}

func (r *sourceRecorder) record(remoteAddr string) {
	host, _, _ := net.SplitHostPort(remoteAddr)
	r.mu.Lock()
	r.seen[host]++
	r.mu.Unlock()
}

func (r *sourceRecorder) take() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := r.seen
	r.seen = map[string]int{}
	return seen
}

func sourceRecordingOrigin(t *testing.T) (string, *sourceRecorder) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	recorder := &sourceRecorder{seen: map[string]int{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.RemoteAddr)
		w.Header().Set("Connection", "close")
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), recorder
}

func sourceTestClient(t *testing.T, sources ...string) *UpstreamClient {
	t.Helper()
	cfg := UpstreamConfig{Loops: 1}
	for _, s := range sources {
		cfg.SourceAddrs = append(cfg.SourceAddrs, netip.MustParseAddr(s))
	}
	client, err := NewUpstreamClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func requestOrigin(t *testing.T, client *UpstreamClient, addr string, times int) {
	t.Helper()
	for range times {
		resp, err := client.Do(&UpstreamRequest{Scheme: "http", Authority: addr, Method: "GET", Path: "/"})
		if err != nil || resp.Status != http.StatusOK {
			t.Fatalf("request failed: resp=%v err=%v", resp, err)
		}
	}
}

func TestUpstreamSourceAddrsSpreadNewConnectionsAcrossTheList(t *testing.T) {
	addr, recorder := sourceRecordingOrigin(t)
	client := sourceTestClient(t, "127.0.0.2", "::ffff:127.0.0.3")
	requestOrigin(t, client, addr, sourceSpreadRequests)
	seen := recorder.take()
	if len(seen) != 2 || seen["127.0.0.2"] == 0 || seen["127.0.0.3"] == 0 {
		t.Fatalf("connections must leave from both listed addresses and no other, got %v", seen)
	}
}

func TestUpstreamSingleSourceAddrIsAlwaysUsed(t *testing.T) {
	addr, recorder := sourceRecordingOrigin(t)
	client := sourceTestClient(t, "127.0.0.2")
	requestOrigin(t, client, addr, 5)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.2"] != 5 {
		t.Fatalf("every connection must leave from the single listed address, got %v", seen)
	}
}

func TestUpstreamSetSourceAddrsAppliesToNewConnections(t *testing.T) {
	addr, recorder := sourceRecordingOrigin(t)
	client := sourceTestClient(t)

	requestOrigin(t, client, addr, 3)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.1"] != 3 {
		t.Fatalf("without source addresses the kernel must choose the source, got %v", seen)
	}

	if err := client.SetSourceAddrs([]netip.Addr{netip.MustParseAddr("127.0.0.2")}); err != nil {
		t.Fatal(err)
	}
	requestOrigin(t, client, addr, 3)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.2"] != 3 {
		t.Fatalf("after SetSourceAddrs new connections must use the list, got %v", seen)
	}

	if err := client.SetSourceAddrs([]netip.Addr{netip.IPv4Unspecified()}); !errors.Is(err, ErrUpstreamBadSourceAddr) {
		t.Fatalf("an unspecified address must be rejected, got %v", err)
	}
	requestOrigin(t, client, addr, 3)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.2"] != 3 {
		t.Fatalf("a rejected update must leave the previous list in place, got %v", seen)
	}

	if err := client.SetSourceAddrs(nil); err != nil {
		t.Fatal(err)
	}
	requestOrigin(t, client, addr, 3)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.1"] != 3 {
		t.Fatalf("clearing the list must hand the choice back to the kernel, got %v", seen)
	}
}

func TestUpstreamSourceAddrsOfOtherFamilyAreNotBound(t *testing.T) {
	addr, recorder := sourceRecordingOrigin(t)
	client := sourceTestClient(t, "2001:db8::1")
	requestOrigin(t, client, addr, 3)
	if seen := recorder.take(); len(seen) != 1 || seen["127.0.0.1"] != 3 {
		t.Fatalf("an IPv4 destination must ignore IPv6-only source addresses, got %v", seen)
	}
}

func TestUpstreamUnusableSourceAddrFailsTheDialAndNamesIt(t *testing.T) {
	const unconfigured = "192.0.2.1"
	addr, recorder := sourceRecordingOrigin(t)
	client := sourceTestClient(t, unconfigured)
	_, err := client.Do(&UpstreamRequest{Scheme: "http", Authority: addr, Method: "GET", Path: "/"})
	if !errors.Is(err, ErrUpstreamDialFailed) || !strings.Contains(err.Error(), unconfigured) {
		t.Fatalf("a failed bind must wrap ErrUpstreamDialFailed and name the source, got %v", err)
	}
	if seen := recorder.take(); len(seen) != 0 {
		t.Fatalf("the origin must not be reached from another address, got %v", seen)
	}
}

func TestNewUpstreamClientRejectsInvalidSourceAddrs(t *testing.T) {
	for _, bad := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Unspecified(), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("ff02::1")} {
		client, err := NewUpstreamClient(UpstreamConfig{Loops: 1, SourceAddrs: []netip.Addr{netip.MustParseAddr("127.0.0.2"), bad}})
		if !errors.Is(err, ErrUpstreamBadSourceAddr) {
			if client != nil {
				client.Close()
			}
			t.Fatalf("%v must be rejected, got %v", bad, err)
		}
	}
}

func TestBindSourceReservesNoPort(t *testing.T) {
	for _, source := range []string{"127.0.0.2", "::1"} {
		src := netip.MustParseAddr(source)
		family, _ := upstreamSockaddr(src, 0)
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Logf("%s: socket unavailable: %v", source, err)
			continue
		}
		if err := bindSource(fd, src); err != nil {
			_ = unix.Close(fd)
			t.Logf("%s: bind unavailable: %v", source, err)
			continue
		}
		local, err := unix.Getsockname(fd)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		port := -1
		switch sa := local.(type) {
		case *unix.SockaddrInet4:
			port = sa.Port
		case *unix.SockaddrInet6:
			port = sa.Port
		}
		if port != 0 {
			t.Fatalf("%s: bind reserved port %d, the port must be chosen at connect", source, port)
		}
		t.Logf("%s: bound with no port reserved", source)
	}
}

func TestSourceAddrPickDoesNotAllocate(t *testing.T) {
	set, err := newSourceAddrSet([]netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")})
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddr("127.0.0.1")
	if allocs := testing.AllocsPerRun(100, func() { _ = set.pick(dst) }); allocs != 0 {
		t.Fatalf("pick allocated %v times per call", allocs)
	}
}
