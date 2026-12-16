//go:build linux && amd64

package core

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (s *Server) DisconnectIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()

	if addr.Is4() {
		key := binary.BigEndian.Uint32(addr.AsSlice())
		s.wakersMu.Lock()
		workers := make([]*epollWorker, 0, len(s.wakers))
		for waker := range s.wakers {
			if w, ok := waker.(*epollWorker); ok {
				workers = append(workers, w)
			}
		}
		s.wakersMu.Unlock()
		for _, w := range workers {
			w.postTask(func(w *epollWorker) { w.closePeer(key) })
		}
	}

	s.trackedConnMu.Lock()
	handed := slices.Clone(s.trackedByPeer[addr])
	s.trackedConnMu.Unlock()
	for _, conn := range handed {
		_ = conn.Close()
	}

	s.quicTimers.closeFromIP(addr)
	return true
}

func sockaddrIPv4(rsa *unix.RawSockaddrAny) uint32 {
	if rsa.Addr.Family != unix.AF_INET {
		return 0
	}
	sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(rsa))
	return binary.BigEndian.Uint32(sa4.Addr[:])
}

func sockaddrAddr(rsa *unix.RawSockaddrAny) netip.Addr {
	if rsa.Addr.Family != unix.AF_INET {
		return netip.Addr{}
	}
	return netip.AddrFrom4((*unix.RawSockaddrInet4)(unsafe.Pointer(rsa)).Addr)
}

func (w *epollWorker) linkPeer(c *epollConn, ip uint32) {
	if ip == 0 {
		return
	}
	if w.peers == nil {
		w.peers = make(map[uint32]*epollConn)
	}
	head := w.peers[ip]
	c.peerIP, c.peerLinked = ip, true
	c.peerPrev, c.peerNext = nil, head
	if head != nil {
		head.peerPrev = c
	}
	w.peers[ip] = c
}

func (w *epollWorker) unlinkPeer(c *epollConn) {
	if !c.peerLinked {
		return
	}
	prev, next := c.peerPrev, c.peerNext
	switch {
	case prev != nil:
		prev.peerNext = next
	case next != nil:
		w.peers[c.peerIP] = next
	default:
		delete(w.peers, c.peerIP)
	}
	if next != nil {
		next.peerPrev = prev
	}
	c.peerPrev, c.peerNext, c.peerLinked = nil, nil, false
}

func (w *epollWorker) closePeer(ip uint32) {
	for c := w.peers[ip]; c != nil; c = w.peers[ip] {
		w.closeConn(c)
		w.unlinkPeer(c)
	}
}

func netAddrIP(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (s *Server) dropTrackedPeerLocked(conn *trackedHandoffConn) {
	peers := s.trackedByPeer[conn.peer]
	i := slices.Index(peers, conn)
	if i < 0 {
		return
	}
	last := len(peers) - 1
	peers[i], peers[last] = peers[last], nil
	if last == 0 {
		delete(s.trackedByPeer, conn.peer)
		return
	}
	s.trackedByPeer[conn.peer] = peers[:last]
}

func (h *quicTimerHub) closeFromIP(addr netip.Addr) {
	h.mu.Lock()
	var conns []*QUICConn
	for qc := range h.conns {
		if qc.currentPath().Addr().Unmap() == addr {
			conns = append(conns, qc)
		}
	}
	h.mu.Unlock()
	for _, qc := range conns {
		qc.closeForShutdown(ErrClientGone)
	}
}
