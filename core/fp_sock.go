//go:build linux && amd64

package core

import (
	"fmt"
	"net/netip"

	"github.com/guno1928/turbo"
	"golang.org/x/sys/unix"
)

type sourceAddrSet struct {
	v4 []netip.Addr
	v6 []netip.Addr
}

func newSourceAddrSet(addrs []netip.Addr) (*sourceAddrSet, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	set := &sourceAddrSet{}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("%w: %s", errFPBadSourceAddr, addr)
		}
		if addr.Is4() {
			set.v4 = append(set.v4, addr)
		} else {
			set.v6 = append(set.v6, addr)
		}
	}
	return set, nil
}

func (s *sourceAddrSet) pick(dst netip.Addr) netip.Addr {
	if s == nil {
		return netip.Addr{}
	}
	candidates := s.v6
	if dst.Is4() {
		candidates = s.v4
	}
	if len(candidates) == 0 {
		return netip.Addr{}
	}
	return candidates[turbo.Intn(len(candidates))]
}

func bindSource(fd int, src netip.Addr) error {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BIND_ADDRESS_NO_PORT, 1)
	_, sa := upstreamSockaddr(src, 0)
	return unix.Bind(fd, sa)
}

func upstreamSockaddr(addr netip.Addr, port uint16) (int, unix.Sockaddr) {
	if addr.Is4() {
		return unix.AF_INET, &unix.SockaddrInet4{Port: int(port), Addr: addr.As4()}
	}
	return unix.AF_INET6, &unix.SockaddrInet6{Port: int(port), Addr: addr.As16()}
}

func dialNonBlocking(addr netip.Addr, port uint16, src netip.Addr) (int, error) {
	family, sa := upstreamSockaddr(addr, port)
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return -1, err
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	if src.IsValid() {
		if err := bindSource(fd, src); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	err = unix.Connect(fd, sa)
	if err != nil && err != unix.EINPROGRESS {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func socketError(fd int) error {
	v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		return err
	}
	if v != 0 {
		return unix.Errno(v)
	}
	return nil
}
