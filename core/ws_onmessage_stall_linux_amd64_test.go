//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	wsStallBlockMsg    = "block"
	wsStallProbeMsg    = "probe"
	wsStallPath        = "/stall"
	wsStallBound       = 3 * 150 * time.Millisecond
	wsStallQuiet       = 150 * time.Millisecond
	wsStallBurst       = 64
	wsStallBurstConns  = 8
	wsStallBlockAt     = 10
	wsStallLargeWrite  = 128 << 10
	wsStallSmallWrites = 16
)

type wsStallServer struct {
	started    chan *WSConn
	release    chan struct{}
	once       sync.Once
	overlaps   atomic.Int32
	closes     atomic.Int32
	afterBlock func(ws *WSConn)
}

func newWSStallServer(t *testing.T) *wsStallServer {
	s := &wsStallServer{started: make(chan *WSConn, 1), release: make(chan struct{})}
	t.Cleanup(s.open)
	return s
}

func (s *wsStallServer) open() {
	s.once.Do(func() { close(s.release) })
}

func (s *wsStallServer) handler() WSEventHandler {
	var inMessage atomic.Int32
	return WSEventHandler{
		OnMessage: func(ws *WSConn, op byte, msg []byte) {
			if !inMessage.CompareAndSwap(0, 1) {
				s.overlaps.Add(1)
			}
			defer inMessage.Store(0)
			if string(msg) == wsStallBlockMsg {
				s.started <- ws
				<-s.release
				if s.afterBlock != nil {
					s.afterBlock(ws)
					return
				}
			}
			_ = ws.WriteMessage(op, msg)
		},
		OnClose: func(ws *WSConn, code uint16) {
			if inMessage.Load() != 0 {
				s.overlaps.Add(1)
			}
			s.closes.Add(1)
		},
	}
}

func (s *wsStallServer) start(t *testing.T, useTLS bool) *testServer {
	return wsEvStartServer(t, useTLS, nil, &wsEvCloseLog{}, func(r *Router) {
		r.GET(wsStallPath, func(req *Request, resp *Response) {
			ServeWebSocketEvents(req, resp, WSUpgradeOptions{}, s.handler())
		})
	})
}

func (s *wsStallServer) waitStarted(t *testing.T) *WSConn {
	t.Helper()
	select {
	case ws := <-s.started:
		return ws
	case <-turbo.After(wsStallBound):
		t.Fatal("the blocking OnMessage never started")
		return nil
	}
}

func (s *wsStallServer) checkNoOverlap(t *testing.T) {
	t.Helper()
	if n := s.overlaps.Load(); n != 0 {
		t.Fatalf("OnMessage overlapped another OnMessage or OnClose %d times", n)
	}
}

func wsStallWaitHandOff(t *testing.T, before uint64) {
	t.Helper()
	waitFor(t, wsStallBound, func() bool { return inlineHandoffs.Load() > before })
}

func wsStallExpect(t *testing.T, c net.Conn, br *bufio.Reader, want []byte, what string) {
	t.Helper()
	_ = c.SetReadDeadline(wallDeadline(wsStallBound))
	frame, err := wsReadServerFrame(br)
	if err != nil {
		t.Fatalf("%s: no frame: %v", what, err)
	}
	if !bytes.Equal(frame.payload, want) {
		t.Fatalf("%s: got %d bytes %.32q, want %d bytes %.32q", what, len(frame.payload), frame.payload, len(want), want)
	}
}

func wsStallWrite(t *testing.T, c net.Conn, frames []byte) {
	t.Helper()
	if _, err := c.Write(frames); err != nil {
		t.Fatal(err)
	}
}

func wsStallBurstFrames(conn int) ([]byte, [][]byte) {
	var out []byte
	want := make([][]byte, wsStallBurst)
	for i := range want {
		msg := []byte("c" + strconv.Itoa(conn) + "-m" + strconv.Itoa(i))
		if conn == 0 && i == wsStallBlockAt {
			msg = []byte(wsStallBlockMsg)
		}
		want[i] = msg
		out = append(out, wsClientFrame(0x80|wsOpText, msg)...)
	}
	return out, want
}

func TestWSEventsBlockingOnMessageDoesNotStallWorker(t *testing.T) {
	for _, tr := range perfTransports {
		t.Run(tr.name, func(t *testing.T) {
			s := newWSStallServer(t)
			ts := s.start(t, tr.tls)
			blocker, blockerBR, _ := wsEvDial(t, ts, wsStallPath)
			other, otherBR, _ := wsEvDial(t, ts, wsStallPath)
			before := inlineHandoffs.Load()

			wsStallWrite(t, blocker, wsClientFrame(0x80|wsOpText, []byte(wsStallBlockMsg)))
			s.waitStarted(t)
			wsStallWrite(t, other, wsClientFrame(0x80|wsOpText, []byte(wsStallProbeMsg)))
			wsStallExpect(t, other, otherBR, []byte(wsStallProbeMsg), "second connection on the same worker while another OnMessage blocked")
			wsStallWaitHandOff(t, before)

			s.open()
			wsStallExpect(t, blocker, blockerBR, []byte(wsStallBlockMsg), "blocked connection after release")
			s.checkNoOverlap(t)
		})
	}
}

func TestWSEventsOrderAcrossHandOff(t *testing.T) {
	for _, tr := range perfTransports {
		t.Run(tr.name, func(t *testing.T) {
			s := newWSStallServer(t)
			ts := s.start(t, tr.tls)
			conns := make([]net.Conn, wsStallBurstConns)
			readers := make([]*bufio.Reader, wsStallBurstConns)
			wants := make([][][]byte, wsStallBurstConns)
			bursts := make([][]byte, wsStallBurstConns)
			for i := range conns {
				conns[i], readers[i], _ = wsEvDial(t, ts, wsStallPath)
				bursts[i], wants[i] = wsStallBurstFrames(i)
			}
			before := inlineHandoffs.Load()

			wsStallWrite(t, conns[0], bursts[0])
			s.waitStarted(t)
			for i := 0; i < wsStallBlockAt; i++ {
				wsStallExpect(t, conns[0], readers[0], wants[0][i], "blocked connection before the block")
			}
			for i := 1; i < len(conns); i++ {
				wsStallWrite(t, conns[i], bursts[i])
			}
			for i := 1; i < len(conns); i++ {
				for j, want := range wants[i] {
					wsStallExpect(t, conns[i], readers[i], want, "conn "+strconv.Itoa(i)+" message "+strconv.Itoa(j)+" while another OnMessage blocked")
				}
			}
			wsStallWaitHandOff(t, before)

			s.open()
			for j := wsStallBlockAt; j < wsStallBurst; j++ {
				wsStallExpect(t, conns[0], readers[0], wants[0][j], "blocked connection message "+strconv.Itoa(j)+" after the hand-off")
			}
			s.checkNoOverlap(t)
		})
	}
}

func TestWSEventsBlockedConnCloseGetsOneOnClose(t *testing.T) {
	closers := []struct {
		name  string
		close func(t *testing.T, c net.Conn, ws *WSConn)
	}{
		{name: "peer", close: func(t *testing.T, c net.Conn, ws *WSConn) { _ = c.Close() }},
		{name: "loop", close: func(t *testing.T, c net.Conn, ws *WSConn) {
			ev := ws.ev
			ev.w.postTask(func(w *epollWorker) { w.closeConn(ev.c) })
		}},
	}
	for _, tr := range perfTransports {
		for _, cl := range closers {
			t.Run(tr.name+"/"+cl.name, func(t *testing.T) {
				s := newWSStallServer(t)
				writeErr := make(chan error, 1)
				s.afterBlock = func(ws *WSConn) { writeErr <- ws.WriteMessage(wsOpText, []byte(wsStallBlockMsg)) }
				ts := s.start(t, tr.tls)
				c, _, _ := wsEvDial(t, ts, wsStallPath)
				before := inlineHandoffs.Load()

				wsStallWrite(t, c, wsClientFrame(0x80|wsOpText, []byte(wsStallBlockMsg)))
				ws := s.waitStarted(t)
				wsStallWaitHandOff(t, before)
				cl.close(t, c, ws)
				turbo.Sleep(wsStallQuiet)
				if n := s.closes.Load(); n != 0 {
					t.Fatalf("OnClose ran %d times while OnMessage was still blocked", n)
				}

				s.open()
				err := <-writeErr
				waitFor(t, wsStallBound, func() bool { return s.closes.Load() > 0 })
				turbo.Sleep(wsStallQuiet)
				if n := s.closes.Load(); n != 1 {
					t.Fatalf("OnClose ran %d times, want exactly once", n)
				}
				if cl.name == "loop" && err == nil {
					t.Fatal("a write after the loop closed the connection succeeded")
				}
				s.checkNoOverlap(t)
				_ = c.Close()
			})
		}
	}
}

func TestWSEventsHandedOffCallbackWritesArriveIntact(t *testing.T) {
	for _, tr := range perfTransports {
		t.Run(tr.name, func(t *testing.T) {
			s := newWSStallServer(t)
			var want [][]byte
			want = append(want, sealBufPattern(wsStallLargeWrite, 1))
			for i := 0; i < wsStallSmallWrites; i++ {
				want = append(want, []byte("small-"+strconv.Itoa(i)))
			}
			want = append(want, sealBufPattern(wsStallLargeWrite, 2))
			writeErrs := make(chan error, len(want))
			s.afterBlock = func(ws *WSConn) {
				for _, m := range want {
					writeErrs <- ws.WriteMessage(wsOpBinary, m)
				}
			}
			ts := s.start(t, tr.tls)
			c, br, _ := wsEvDial(t, ts, wsStallPath)
			before := inlineHandoffs.Load()

			wsStallWrite(t, c, wsClientFrame(0x80|wsOpText, []byte(wsStallBlockMsg)))
			s.waitStarted(t)
			wsStallWaitHandOff(t, before)
			s.open()
			for i, m := range want {
				wsStallExpect(t, c, br, m, "handed-off write "+strconv.Itoa(i))
			}
			for range want {
				if err := <-writeErrs; err != nil {
					t.Fatalf("handed-off write failed: %v", err)
				}
			}
			wsStallWrite(t, c, wsClientFrame(0x80|wsOpText, []byte(wsStallProbeMsg)))
			wsStallExpect(t, c, br, []byte(wsStallProbeMsg), "echo after the handed-off delivery completed")
			s.checkNoOverlap(t)
		})
	}
}
