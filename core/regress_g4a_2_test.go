//go:build linux && amd64

package core

import (
	"testing"

	"github.com/guno1928/turbo"
)

func g4aH2Fixture() (*beLoop, *backendConn) {
	loop, conn, _ := exhaustionFixture()
	loop.conns = []*backendConn{conn}
	return loop, conn
}

func g4aExchange(conn *backendConn, deadlineOffsetNano int64) *Exchange {
	ex := exhaustionExchange(conn.key)
	ex.deadline = turbo.UnixNano() + deadlineOffsetNano
	return ex
}

func Test_GCR_g4a_2_H2PendingOnStalledHandshakeNeverTimesOut(t *testing.T) {
	loop, conn := g4aH2Fixture()
	conn.state = connHandshaking
	ex := g4aExchange(conn, -1e9)
	conn.h2.pending = []*Exchange{ex}
	loop.sweepBackends(turbo.UnixNano())
	if !ex.finished {
		t.Fatalf("pending exchange on an H2 connection stuck in handshake is past its deadline but was not failed; conn state=%d pending=%d", conn.state, len(conn.h2.pending))
	}
}

func Test_GCR_g4a_2_H2PendingAfterGoAwayNeverTimesOut(t *testing.T) {
	loop, conn := g4aH2Fixture()
	waiting := g4aExchange(conn, -1e9)
	conn.h2.pending = []*Exchange{waiting}
	if err := loop.h2proto.handleFrame(conn, h2FrameGoAway, 0, 0, make([]byte, 8)); err != nil {
		t.Fatalf("goaway: %v", err)
	}
	loop.sweepBackends(turbo.UnixNano())
	if !waiting.finished {
		t.Fatalf("exchange pending behind a GOAWAY is past its deadline but was never failed or retried")
	}
}

func Test_GCR_g4a_2_H2PendingNotFlushedWhenStreamTimesOut(t *testing.T) {
	loop, conn := g4aH2Fixture()
	conn.h2.maxConcurrent = 1
	first := g4aExchange(conn, -1e9)
	second := g4aExchange(conn, 60e9)
	conn.h2.pending = []*Exchange{first, second}
	loop.h2proto.flushPending(conn)
	if len(conn.h2.streams) != 1 || len(conn.h2.pending) != 1 {
		t.Fatalf("setup: streams=%d pending=%d", len(conn.h2.streams), len(conn.h2.pending))
	}
	loop.sweepBackends(turbo.UnixNano())
	if !first.finished {
		t.Fatalf("setup: first stream was not timed out")
	}
	if len(conn.h2.pending) != 0 {
		t.Fatalf("stream timeout freed a concurrency slot but the queued exchange was not sent: pending=%d streams=%d", len(conn.h2.pending), len(conn.h2.streams))
	}
}
