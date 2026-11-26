//go:build linux && amd64

package core

import (
	"bytes"
	"strconv"
	"testing"
)

const perfSealBufConnsPerWorker = 32

func perfSealBufIdleCycle(tb testing.TB, size int, tls12 bool) func() {
	tc := perfTLSRespCase{size: size, tls12: tls12, borrowedBody: true}
	w := &epollWorker{}
	conns := make([]*epollConn, perfSealBufConnsPerWorker)
	for i := range conns {
		c := perfTLSSealConn(tb, tls12)
		releaseIOBuf(c.writeBuf)
		releaseIOBuf(c.plainBuf)
		c.writeBuf, c.plainBuf = nil, nil
		c.worker = w
		conns[i] = c
	}
	body := bytes.Repeat([]byte{'z'}, size)
	bodyText := string(body)
	req := &Request{Method: "GET"}
	return func() {
		for _, c := range conns {
			c.writeBuf = w.acquireWriteBuf()
			c.plainBuf = w.acquireWriteBuf()
			c.appBuf = w.acquireWriteBuf()
			perfTLSPrepareResponse(c, tc, req, body, bodyText)
			perfTLSEmitAndDrain(c, nil)
		}
		for _, c := range conns {
			w.releaseIdleBuffers(c)
		}
	}
}

func TestPerfSealBufIdleCycleZeroAlloc(t *testing.T) {
	perfTLSSkipUnderRace(t)
	for _, tls12 := range []bool{false, true} {
		for _, size := range []int{16 << 10, 64 << 10, 1 << 20} {
			cycle := perfSealBufIdleCycle(t, size, tls12)
			cycle()
			perfTLSRequireZeroAllocs(t, "TLS H1 responses on "+strconv.Itoa(perfSealBufConnsPerWorker)+" conns with idle buffer release, tls12="+strconv.FormatBool(tls12)+" size="+strconv.Itoa(size), cycle)
		}
	}
}

func perfSealBufIdleCycleBench(b *testing.B, size int, tls12 bool) {
	cycle := perfSealBufIdleCycle(b, size, tls12)
	cycle()
	b.SetBytes(int64(size) * perfSealBufConnsPerWorker)
	b.ReportAllocs()
	for b.Loop() {
		cycle()
	}
}

func BenchmarkPerfSealBufIdleCycleTLS13Resp16K(b *testing.B) {
	perfSealBufIdleCycleBench(b, 16<<10, false)
}

func BenchmarkPerfSealBufIdleCycleTLS13Resp64K(b *testing.B) {
	perfSealBufIdleCycleBench(b, 64<<10, false)
}

func BenchmarkPerfSealBufIdleCycleTLS13Resp1M(b *testing.B) {
	perfSealBufIdleCycleBench(b, 1<<20, false)
}

func BenchmarkPerfSealBufIdleCycleTLS12Resp64K(b *testing.B) {
	perfSealBufIdleCycleBench(b, 64<<10, true)
}
