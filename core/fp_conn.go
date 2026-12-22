//go:build linux && amd64

package core

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

const (
	connConnecting = iota
	connHandshaking
	connReady
	connClosed
	connResolving
)

const (
	backendSocketEvents = unix.EPOLLIN | unix.EPOLLOUT | unix.EPOLLRDHUP | unix.EPOLLET
	dnsSocketEvents     = unix.EPOLLIN | unix.EPOLLET
)

const fpMaxBackendConns = 4096

type transport interface {
	start(c *backendConn) error
	feed(c *backendConn, raw []byte) error
	wrapOut(c *backendConn, plain []byte) error
	negotiatedALPN() string
}

type protoHandler interface {
	connReady(c *backendConn) error
	attach(c *backendConn) error
	onData(c *backendConn, data []byte) error
	onPeerClose(c *backendConn)
	canIdle(c *backendConn) bool
}

type backendConn struct {
	fd            int
	be            *beLoop
	key           poolKey
	state         int8
	reused        bool
	gotBytes      bool
	inIdle        bool
	readPaused    bool
	closeNotified bool
	tunnelClient  *epollConn
	transport     transport
	proto         protoHandler
	cur           *Exchange
	h2            *h2Conn
	wbuf          byteBuffer
	rbuf          byteBuffer
	h1            h1Parser
	dns           *fpDNSQuery
	idleDeadline  int64
	openedSeq     uint32
	reading       bool

	uploadsWaiting int

	// Pool limits inherited from the domain that opened or last reused this
	// connection. Zero means fall back to the loop defaults.
	maxIdle         int
	idleTimeoutNano int64
}

// adoptLimits copies an exchange's per-domain pool settings onto the connection
// serving it. Two domains sharing one origin therefore take last-writer-wins.
func (c *backendConn) adoptLimits(ex *Exchange) {
	if ex.maxIdle > 0 {
		c.maxIdle = ex.maxIdle
	}
	if ex.idleTimeoutNano > 0 {
		c.idleTimeoutNano = ex.idleTimeoutNano
	}
}

// staleInBatch reports whether c was created during the epoll batch being
// dispatched, which means any event for its descriptor in that batch belongs to
// a previous owner of the descriptor.
func (l *beLoop) staleInBatch(c *backendConn) bool {
	return c.openedSeq == l.seq
}

func (l *beLoop) newConn(ex *Exchange) {
	if l.liveConns >= fpMaxBackendConns {
		l.finish(ex, errFPTooManyConns)
		return
	}
	c := &backendConn{fd: -1, be: l, key: ex.key, state: connConnecting}
	c.adoptLimits(ex)
	c.transport = l.newTransport(ex)
	if ex.key.h2 {
		c.proto = &l.h2proto
		c.h2init()
		l.h2conns[ex.key] = c
	} else {
		c.proto = &l.h1proto
	}
	l.liveConns++
	l.assign(c, ex)
	var err error
	if ex.ip.IsValid() {
		err = l.dialBackend(c, ex.ip, ex.port)
	} else {
		err = l.startResolve(c, ex)
	}
	if err != nil {
		l.closeConn(c, err)
	}
}

func (l *beLoop) dialBackend(c *backendConn, ip netip.Addr, port uint16) error {
	if l.cfg.AllowAddr != nil && !l.cfg.AllowAddr(ip) {
		return errFPDialBlocked
	}
	src := l.sourceAddrFor(ip)
	fd, err := dialNonBlocking(ip, port, src)
	if err != nil {
		if src.IsValid() {
			return fmt.Errorf("%w: source %s: %v", errFPDialFailed, src, err)
		}
		return errFPDialFailed
	}
	c.state = connConnecting
	if err := l.adoptSocket(c, fd, backendSocketEvents); err != nil {
		return errFPDialFailed
	}
	return nil
}

func (l *beLoop) sourceAddrFor(dst netip.Addr) netip.Addr {
	if l.liveSourceAddrs == nil {
		return netip.Addr{}
	}
	return l.liveSourceAddrs.Load().pick(dst)
}

func (l *beLoop) adoptSocket(c *backendConn, fd int, events uint32) error {
	ev := unix.EpollEvent{Events: events, Fd: int32(fd), Pad: epollFDClassBackend}
	if err := unix.EpollCtl(l.ep, unix.EPOLL_CTL_ADD, fd, &ev); err != nil {
		_ = unix.Close(fd)
		return err
	}
	l.ensureFD(fd)
	l.conns[fd] = c
	c.fd = fd
	c.openedSeq = l.seq
	return nil
}

func (l *beLoop) releaseSocket(c *backendConn) {
	if c.fd < 0 {
		return
	}
	_ = unix.Close(c.fd)
	if c.fd < len(l.conns) {
		l.conns[c.fd] = nil
	}
	c.fd = -1
}

func (l *beLoop) assign(c *backendConn, ex *Exchange) {
	c.adoptLimits(ex)
	if c.key.h2 {
		c.h2.pending = append(c.h2.pending, ex)
		if c.state == connReady {
			l.h2proto.flushPending(c)
		}
		return
	}
	c.cur = ex
	ex.bc = c
	if c.state == connReady {
		if err := l.h1proto.attach(c); err != nil {
			l.closeConn(c, err)
		}
	}
}

func (c *backendConn) send(p []byte) {
	_ = c.transport.wrapOut(c, p)
}

func (l *beLoop) onConnConnected(c *backendConn) {
	if err := socketError(c.fd); err != nil {
		l.closeConn(c, errFPDialFailed)
		return
	}
	c.state = connHandshaking
	if err := c.transport.start(c); err != nil {
		l.closeConn(c, err)
		return
	}
	l.flushWrites(c)
}

func (l *beLoop) onTransportReady(c *backendConn) {
	c.state = connReady
	if err := c.proto.connReady(c); err != nil {
		l.closeConn(c, err)
	}
}

// readable drains the backend socket. Relaying a chunk can flush the client,
// which on draining wants to resume this very connection, so the read is
// guarded against re-entering itself: doing so would run the response parser
// recursively and complete an exchange the outer frame still holds.
func (l *beLoop) readable(c *backendConn) {
	l.readableUntil(c, false)
}

func (l *beLoop) readableUntil(c *backendConn, peerHungUp bool) {
	if c.reading {
		return
	}
	c.reading = true
	defer l.endRead(c)
	if c.dns != nil {
		l.dnsReadable(c)
		return
	}
	l.readLoop(c, peerHungUp)
}

func (l *beLoop) endRead(c *backendConn) {
	c.reading = false
	if r := recover(); r != nil {
		l.afterPanic(c, r)
	}
}

func (l *beLoop) recoverSweep(c *backendConn) {
	if r := recover(); r != nil {
		l.afterPanic(c, r)
	}
}

func (l *beLoop) afterPanic(c *backendConn, recovered any) {
	defer func() {
		if again := recover(); again != nil {
			l.panicReporter.reportPanic(nil, again)
		}
	}()
	l.panicReporter.reportPanic(nil, recovered)
	l.closeConn(c, errFPBadResponse)
}

func (l *beLoop) readLoop(c *backendConn, peerHungUp bool) {
	scratch := l.readScratch()
	for c.state != connClosed {
		// A pause applied while relaying takes effect immediately, so a fast
		// backend cannot outrun a slow client within a single wake-up.
		if c.readPaused {
			return
		}
		n, err := socketRecv(c.fd, scratch)
		if n > 0 {
			c.gotBytes = true
			if ex := c.cur; ex != nil && ex.readTimeoutNano > 0 {
				ex.deadline = l.nowNano() + ex.readTimeoutNano
			}
			if c.tunnelClient != nil {
				l.sink.tunnelToClient(c, scratch[:n])
				if n < len(scratch) && !peerHungUp {
					return
				}
				continue
			}
			if ferr := c.transport.feed(c, scratch[:n]); ferr != nil {
				if ferr == errFPCloseNotify {
					l.peerClosed(c)
					return
				}
				l.closeConn(c, ferr)
				return
			}
			if n < len(scratch) && !peerHungUp {
				return
			}
			continue
		}
		if n == 0 {
			l.peerClosed(c)
			return
		}
		if err == unix.EAGAIN {
			return
		}
		if err == unix.EINTR {
			continue
		}
		l.closeConn(c, err)
		return
	}
}

const tlsAlertLen = 2

func (c *backendConn) alertReceived(alert []byte) error {
	if len(alert) == tlsAlertLen && tlsAlert(alert[1]) == alertCloseNotify {
		c.closeNotified = true
		return errFPCloseNotify
	}
	return errFPConnClosed
}

func (l *beLoop) peerClosed(c *backendConn) {
	if c.tunnelClient != nil {
		l.sink.closeTunnelPeer(c)
		l.closeConn(c, errFPConnClosed)
		return
	}
	if c.state == connReady && !c.key.h2 && c.cur != nil {
		if c.key.tls && !c.closeNotified && c.h1.phase == h1PhaseBodyEOF {
			l.closeConn(c, errFPTruncated)
			return
		}
		c.proto.onPeerClose(c)
		if c.state == connClosed {
			return
		}
	}
	l.closeConn(c, errFPConnClosed)
}

func (l *beLoop) pauseBackendRead(c *backendConn) {
	if c.readPaused || c.state == connClosed || c.fd < 0 {
		return
	}
	c.readPaused = true
	ev := unix.EpollEvent{
		Events: unix.EPOLLOUT | unix.EPOLLRDHUP | unix.EPOLLET,
		Fd:     int32(c.fd),
		Pad:    epollFDClassBackend,
	}
	_ = unix.EpollCtl(l.ep, unix.EPOLL_CTL_MOD, c.fd, &ev)
}

func (l *beLoop) resumeBackendRead(c *backendConn) {
	if !c.readPaused || c.state == connClosed || c.fd < 0 {
		return
	}
	c.readPaused = false
	ev := unix.EpollEvent{
		Events: unix.EPOLLIN | unix.EPOLLOUT | unix.EPOLLRDHUP | unix.EPOLLET,
		Fd:     int32(c.fd),
		Pad:    epollFDClassBackend,
	}
	_ = unix.EpollCtl(l.ep, unix.EPOLL_CTL_MOD, c.fd, &ev)
	l.readable(c)
}

func (l *beLoop) flushWrites(c *backendConn) {
	for c.state != connClosed {
		p := c.wbuf.unread()
		if len(p) == 0 {
			c.wbuf.releaseLarge()
			l.wakeWaitingUploads(c)
			return
		}
		n, err := socketSend(c.fd, p)
		if n > 0 {
			c.wbuf.consume(n)
			if c.state == connReady && c.cur != nil {
				c.cur.wroteRequest = true
			}
			continue
		}
		if err == unix.EAGAIN {
			c.wbuf.compact()
			l.wakeWaitingUploads(c)
			return
		}
		if err == unix.EINTR {
			continue
		}
		l.closeConn(c, err)
		return
	}
}

func (l *beLoop) sendDirect(c *backendConn, p []byte) {
	for len(p) > 0 && c.state != connClosed {
		n, err := socketSend(c.fd, p)
		if n > 0 {
			p = p[n:]
			if c.state == connReady && c.cur != nil {
				c.cur.wroteRequest = true
			}
			continue
		}
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			c.wbuf.queue(p)
			break
		}
		l.closeConn(c, err)
		return
	}
	if c.state != connClosed {
		l.wakeWaitingUploads(c)
	}
}

func (l *beLoop) closeConn(c *backendConn, err error) {
	if c.state == connClosed {
		return
	}
	c.state = connClosed
	l.liveConns--
	l.releaseSocket(c)
	if c.tunnelClient != nil {
		l.sink.closeTunnelPeer(c)
	}
	if c.dns != nil {
		l.dnsAbandon(c)
	}
	l.removeIdle(c)
	if c.key.h2 && l.h2conns[c.key] == c {
		delete(l.h2conns, c.key)
	}
	if c.h2 != nil {
		c.h2.failAll(l, c, err)
		return
	}
	if ex := c.cur; ex != nil {
		c.cur = nil
		l.failOrRetry(ex, err, c)
	}
}

func (l *beLoop) failOrRetry(ex *Exchange, err error, c *backendConn) {
	if err == nil {
		err = errFPConnClosed
	}
	if c.reused && !c.gotBytes && !ex.retried && err != errFPTimeout && (!ex.wroteRequest || ex.replayable) {
		ex.retried = true
		l.startExchange(ex)
		return
	}
	l.finish(ex, err)
}

func (l *beLoop) finish(ex *Exchange, err error) {
	if ex.finished {
		return
	}
	ex.finished = true
	ex.err = err
	if ex.pipe != nil {
		ex.pipe.deliverBuffered(&ex.resp, err)
	}
	if ex.done != nil {
		close(ex.done)
		return
	}
	l.sink.exchangeDone(ex)
}
