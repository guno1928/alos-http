//go:build linux && amd64

package core

import (
	"bufio"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	wsSpillPath        = "/spill"
	wsSpillConns       = 8
	wsSpillMessages    = 12
	wsSpillRounds      = 12
	wsSpillHandlerTime = time.Millisecond
)

type wsSpillServer struct {
	overlaps atomic.Int32
}

func (s *wsSpillServer) handler() WSEventHandler {
	var inMessage atomic.Int32
	return WSEventHandler{
		OnMessage: func(ws *WSConn, op byte, msg []byte) {
			if !inMessage.CompareAndSwap(0, 1) {
				s.overlaps.Add(1)
			}
			defer inMessage.Store(0)
			turbo.Sleep(wsSpillHandlerTime)
			_ = ws.WriteMessage(op, msg)
		},
	}
}

func wsSpillBurst(conn, round int) ([]byte, [][]byte) {
	var frames []byte
	want := make([][]byte, wsSpillMessages)
	for i := range want {
		want[i] = []byte("c" + strconv.Itoa(conn) + "-r" + strconv.Itoa(round) + "-m" + strconv.Itoa(i))
		frames = append(frames, wsClientFrame(0x80|wsOpText, want[i])...)
	}
	return frames, want
}

func wsSpillExchange(c net.Conn, br *bufio.Reader, conn, round int) string {
	frames, want := wsSpillBurst(conn, round)
	if _, err := c.Write(frames); err != nil {
		return "conn " + strconv.Itoa(conn) + " write: " + err.Error()
	}
	_ = c.SetReadDeadline(wallDeadline(wsStallBound))
	for i, msg := range want {
		frame, err := wsReadServerFrame(br)
		if err != nil {
			return "conn " + strconv.Itoa(conn) + " message " + strconv.Itoa(i) + ": " + err.Error()
		}
		if string(frame.payload) != string(msg) {
			return "conn " + strconv.Itoa(conn) + " message " + strconv.Itoa(i) + ": got " + string(frame.payload) + " want " + string(msg)
		}
	}
	return ""
}

func TestWSEventsSpilledDeliveriesStayOrderedPerConn(t *testing.T) {
	for _, tr := range perfTransports {
		t.Run(tr.name, func(t *testing.T) {
			s := &wsSpillServer{}
			ts := wsEvStartServer(t, tr.tls, nil, &wsEvCloseLog{}, func(r *Router) {
				r.GET(wsSpillPath, func(req *Request, resp *Response) {
					ServeWebSocketEvents(req, resp, WSUpgradeOptions{}, s.handler())
				})
			})
			conns := make([]net.Conn, wsSpillConns)
			readers := make([]*bufio.Reader, wsSpillConns)
			for i := range conns {
				conns[i], readers[i], _ = wsEvDial(t, ts, wsSpillPath)
			}
			before := wsSpilledDeliveries.Load()
			for round := 0; round < wsSpillRounds && wsSpilledDeliveries.Load() == before; round++ {
				var wg sync.WaitGroup
				failures := make(chan string, wsSpillConns)
				for i := range conns {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if failure := wsSpillExchange(conns[i], readers[i], i, round); failure != "" {
							failures <- failure
						}
					}()
				}
				wg.Wait()
				close(failures)
				for failure := range failures {
					t.Fatalf("round %d: %s", round, failure)
				}
			}
			if wsSpilledDeliveries.Load() == before {
				t.Fatalf("no delivery left the event loop in %d rounds of %d simultaneous bursts", wsSpillRounds, wsSpillConns)
			}
			if n := s.overlaps.Load(); n != 0 {
				t.Fatalf("OnMessage ran concurrently for one connection %d times", n)
			}
		})
	}
}
