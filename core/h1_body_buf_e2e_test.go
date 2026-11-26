//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	h1BodyBufSteadyUploads = 12
	h1BodyBufWarmUploads   = 3
	h1BodyBufUploadBytes   = 1 << 20
	h1BodyBufPlainAllocMax = h1BodyBufUploadBytes + h1BodyBufUploadBytes/4
	h1BodyBufTLSAllocMax   = 2 * h1BodyBufUploadBytes
	h1BodyBufWaiters       = 48
	h1BodyBufHeldPerWaiter = 192 << 10
	h1BodyBufChunkBytes    = 7001
	h1BodyBufChunkedEvery  = 4
	h1BodyBufKeepAlivePass = 2
	h1BodyBufWriteWhole    = "whole"
	h1BodyBufWriteSplit    = "split"
)

var (
	h1BodyBufKeepAliveSizes = []int{
		100, 70000, 9000, 1 << 20, 5, 300000, 300000, 8192, 8191, 0, 65536, 65537, 1 << 20, 20000, 131072, 1, 1 << 20,
	}
	h1BodyBufPipelineSizes = []int{200000, 3000, 70000, 9000, 0, 1 << 20, 12, 40000}
	h1BodyBufWriteModes    = []string{h1BodyBufWriteWhole, h1BodyBufWriteSplit}
)

func h1BodyBufHead(ts *testServer, bodyLen int) []byte {
	return []byte("POST /digest HTTP/1.1\r\nHost: " + ts.domain + "\r\nContent-Length: " + strconv.Itoa(bodyLen) + "\r\n\r\n")
}

func h1BodyBufChunked(ts *testServer, body []byte) []byte {
	out := []byte("POST /digest HTTP/1.1\r\nHost: " + ts.domain + "\r\nTransfer-Encoding: chunked\r\n\r\n")
	for off := 0; off < len(body); off += h1BodyBufChunkBytes {
		end := min(off+h1BodyBufChunkBytes, len(body))
		out = strconv.AppendInt(out, int64(end-off), 16)
		out = append(out, "\r\n"...)
		out = append(out, body[off:end]...)
		out = append(out, "\r\n"...)
	}
	return append(out, "0\r\n\r\n"...)
}

func h1BodyBufEncode(ts *testServer, index int, body []byte) []byte {
	if index%h1BodyBufChunkedEvery == h1BodyBufChunkedEvery-1 {
		return h1BodyBufChunked(ts, body)
	}
	return append(h1BodyBufHead(ts, len(body)), body...)
}

func h1BodyBufReadDigest(br *bufio.Reader) (status int, digest string, err error) {
	resp, err := http.ReadResponse(br, &http.Request{Method: "POST"})
	if err != nil {
		return 0, "", err
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(got), err
}

func h1BodyBufExpectDigest(t *testing.T, br *bufio.Reader, index int, body []byte) {
	t.Helper()
	status, got, err := h1BodyBufReadDigest(br)
	if err != nil || status != 200 || got != readScratchDigest(body) {
		t.Fatalf("request %d (%d bytes): status %d body %q err %v", index, len(body), status, got, err)
	}
}

func h1BodyBufWriter(conn net.Conn, mode string) io.Writer {
	if mode == h1BodyBufWriteSplit {
		return &splitWriteConn{Conn: conn, maxChunk: readScratchMaxChunk}
	}
	return conn
}

func h1BodyBufDial(t *testing.T, ts *testServer) net.Conn {
	t.Helper()
	conn := ts.dial(t)
	_ = conn.SetDeadline(wallDeadline(readScratchCeiling))
	return conn
}

func h1BodyBufEachMode(t *testing.T, run func(t *testing.T, ts *testServer, conn net.Conn, out io.Writer)) {
	for _, useTLS := range []bool{false, true} {
		ts := startReadScratchServer(t, useTLS, nil)
		for _, mode := range h1BodyBufWriteModes {
			t.Run("tls="+strconv.FormatBool(useTLS)+"/"+mode, func(t *testing.T) {
				conn := h1BodyBufDial(t, ts)
				run(t, ts, conn, h1BodyBufWriter(conn, mode))
			})
		}
	}
}

func TestH1BodyBufKeepAliveIntegrity(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	h1BodyBufEachMode(t, func(t *testing.T, ts *testServer, conn net.Conn, out io.Writer) {
		br := bufio.NewReader(conn)
		for pass := 0; pass < h1BodyBufKeepAlivePass; pass++ {
			for i, size := range h1BodyBufKeepAliveSizes {
				body := readScratchPayload(seed, i+pass, size)
				if _, err := out.Write(h1BodyBufEncode(ts, i+pass, body)); err != nil {
					t.Fatalf("write request %d: %v", i, err)
				}
				h1BodyBufExpectDigest(t, br, i, body)
			}
		}
	})
}

func TestH1BodyBufPipelinedRequests(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	h1BodyBufEachMode(t, func(t *testing.T, ts *testServer, conn net.Conn, out io.Writer) {
		br := bufio.NewReader(conn)
		bodies := make([][]byte, len(h1BodyBufPipelineSizes))
		var wire []byte
		for i, size := range h1BodyBufPipelineSizes {
			bodies[i] = readScratchPayload(seed, i, size)
			wire = append(wire, h1BodyBufEncode(ts, i, bodies[i])...)
		}
		writeErr := make(chan error, 1)
		go func() {
			_, err := out.Write(wire)
			writeErr <- err
		}()
		for i, body := range bodies {
			h1BodyBufExpectDigest(t, br, i, body)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("write pipeline: %v", err)
		}
	})
}

func TestH1BodyBufUploadAllocatesOneBuffer(t *testing.T) {
	t.Run("plain", func(t *testing.T) { h1BodyBufCheckUploadAllocs(t, false, h1BodyBufPlainAllocMax) })
	t.Run("tls", func(t *testing.T) { h1BodyBufCheckUploadAllocs(t, true, h1BodyBufTLSAllocMax) })
}

func h1BodyBufCheckUploadAllocs(t *testing.T, useTLS bool, maxPerUpload uint64) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	ts := startReadScratchServer(t, useTLS, nil)
	conn := h1BodyBufDial(t, ts)
	br := bufio.NewReader(conn)
	body := readScratchPayload(seed, 0, h1BodyBufUploadBytes)
	wire := append(h1BodyBufHead(ts, len(body)), body...)
	exchange := func(index int) {
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("write upload %d: %v", index, err)
		}
		h1BodyBufExpectDigest(t, br, index, body)
	}
	for i := 0; i < h1BodyBufWarmUploads; i++ {
		exchange(i)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < h1BodyBufSteadyUploads; i++ {
		exchange(i)
	}
	runtime.ReadMemStats(&after)
	perUpload := (after.TotalAlloc - before.TotalAlloc) / h1BodyBufSteadyUploads
	t.Logf("%d bytes allocated per %d-byte upload", perUpload, h1BodyBufUploadBytes)
	if perUpload > maxPerUpload {
		t.Fatalf("each %d-byte keep-alive upload allocated %d bytes, want at most %d", h1BodyBufUploadBytes, perUpload, maxPerUpload)
	}
}

func h1BodyBufLiveHeap() int64 {
	var stats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}

func TestH1BodyBufWaitingUploadsHoldBoundedInput(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	ts := startReadScratchServer(t, false, func(c *Config) { c.MaxInFlightBodyBytes = admissionBudget })
	holder := admissionPinBudgetOn(t, ts, readScratchProto{name: "h1"})
	body := readScratchPayload(seed, 0, h1BodyBufUploadBytes)
	head := h1BodyBufHead(ts, len(body))
	want := readScratchDigest(body)
	conns := make([]net.Conn, h1BodyBufWaiters)
	for i := range conns {
		conns[i] = h1BodyBufDial(t, ts)
	}
	baseline := h1BodyBufLiveHeap()
	var wg sync.WaitGroup
	failures := make(chan string, h1BodyBufWaiters)
	for i, conn := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := conn.Write(head); err != nil {
				failures <- "waiter " + strconv.Itoa(i) + " head: " + err.Error()
				return
			}
			if _, err := conn.Write(body); err != nil {
				failures <- "waiter " + strconv.Itoa(i) + " body: " + err.Error()
				return
			}
			status, got, err := h1BodyBufReadDigest(bufio.NewReader(conn))
			if err != nil || status != 200 || got != want {
				failures <- "waiter " + strconv.Itoa(i) + ": status " + strconv.Itoa(status) + " body " + got
			}
		}()
	}
	time.Sleep(admissionShortWait)
	held := h1BodyBufLiveHeap() - baseline
	if limit := int64(h1BodyBufWaiters * h1BodyBufHeldPerWaiter); held > limit {
		t.Errorf("%d waiting uploads hold %d bytes of heap, want at most %d", h1BodyBufWaiters, held, limit)
	}
	_ = holder.Close()
	wg.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
	admissionAwaitIdle(t, ts.srv)
}
