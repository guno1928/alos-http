//go:build linux && amd64

package core

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

const (
	h2LoadConns      = 20
	h2LoadStreams    = 50
	h2LoadBody       = 1 << 20
	h2LoadHeapLimit  = 330 << 20
	h2LoadDeadline   = 60 * time.Second
	h2OpenWindowSize = 1 << 30
)

func startH2LoadServer(t *testing.T) string {
	shared := make([]byte, h2LoadBody)
	return startH2FixServer(t, func(c *Config) { c.MaxConns = -1 }, func(s *Server) {
		s.Router.GET("/copy", func(_ *Request, w *Response) { w.Bytes(shared) })
		s.Router.GET("/shared", func(_ *Request, w *Response) { w.BytesNoCopy(shared) })
		s.Router.GET("/small", func(_ *Request, w *Response) { w.String("ok") })
		s.Router.GET("/stream", func(_ *Request, w *Response) {
			sw := w.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			w.SetStreamer(sw)
			for range 16 {
				if sw.WriteChunk(shared[:h2LoadBody/16]) != nil {
					return
				}
			}
			_ = sw.Close()
		})
	})
}

func openH2Load(addr, path string, streams int, window uint32) (net.Conn, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(wallDeadline(h2LoadDeadline))
	out := append([]byte(nil), H2ClientPreface[:]...)
	settings := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(nil, H2SettingInitialWindowSize), window)
	out = appendH2Frame(out, H2FrameSettings, 0, 0, settings)
	out = appendH2WindowUpdateFrame(out, 0, h2OpenWindowSize)
	for i := range streams {
		out = appendH2Frame(out, H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, uint32(2*i+1), h2FixRequestBlock("GET", path))
	}
	_, err = conn.Write(out)
	return conn, err
}

func readH2Load(conn net.Conn, streams int) (ended, resets, body int, err error) {
	r := bufio.NewReaderSize(conn, 64<<10)
	for ended+resets < streams {
		var head [h2FrameHeaderLen]byte
		if _, err = io.ReadFull(r, head[:]); err != nil {
			return ended, resets, body, err
		}
		length := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
		if _, err = r.Discard(length); err != nil {
			return ended, resets, body, err
		}
		switch {
		case head[3] == H2FrameRSTStream:
			resets++
			continue
		case head[3] == H2FrameGoAway:
			return ended, resets, body, io.ErrUnexpectedEOF
		case head[3] == H2FrameData:
			body += length
		}
		if (head[3] == H2FrameData || head[3] == H2FrameHeaders) && head[4]&H2FlagEndStream != 0 {
			ended++
		}
	}
	return ended, resets, body, nil
}

func TestH2ConcurrentLargeResponsesStayWithinMemory(t *testing.T) {
	addr := startH2LoadServer(t)
	for _, path := range []string{"/copy", "/stream"} {
		t.Run(path[1:], func(t *testing.T) {
			peak := startPerfH2HeapPeak(t)
			var wg sync.WaitGroup
			for range h2LoadConns {
				wg.Go(func() {
					conn, err := openH2Load(addr, path, h2LoadStreams, h2OpenWindowSize)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					ended, resets, body, err := readH2Load(conn, h2LoadStreams)
					if err != nil || ended != h2LoadStreams || body != h2LoadStreams*h2LoadBody {
						t.Errorf("ended %d reset %d body %d err %v", ended, resets, body, err)
					}
				})
			}
			wg.Wait()
			used := peak.finish()
			t.Logf("peak heap %d MB for %d MB of responses", used>>20, h2LoadConns*h2LoadStreams*h2LoadBody>>20)
			if used > h2LoadHeapLimit {
				t.Fatalf("peak heap %d MB, limit %d MB", used>>20, h2LoadHeapLimit>>20)
			}
		})
	}
}

func TestH2SharedBodiesAreNotChargedToTheConnection(t *testing.T) {
	addr := startH2LoadServer(t)
	conn, err := openH2Load(addr, "/shared", 100, h2OpenWindowSize)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(150 * time.Millisecond)
	ended, resets, body, err := readH2Load(conn, 100)
	if err != nil || ended != 100 || body != 100*h2LoadBody {
		t.Fatalf("ended %d reset %d body %d err %v", ended, resets, body, err)
	}
}

func TestH2PausedDownloadsDoNotBlockSmallRequests(t *testing.T) {
	addr := startH2LoadServer(t)
	conn, err := openH2Load(addr, "/copy", 4, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	small := appendH2Frame(nil, H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, 9, h2FixRequestBlock("GET", "/small"))
	if _, err := conn.Write(small); err != nil {
		t.Fatal(err)
	}
	if ended, resets, _, err := readH2Load(conn, 1); err != nil || ended != 1 || resets != 0 {
		t.Fatalf("small request behind paused downloads: ended %d reset %d err %v", ended, resets, err)
	}
}

func TestH2HeldStreamsAreReleasedWithTheConnection(t *testing.T) {
	addr := startH2LoadServer(t)
	for range 5 {
		conn, err := openH2Load(addr, "/copy", h2LoadStreams, 1000)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
		conn.Close()
	}
	conn, err := openH2Load(addr, "/small", h2LoadStreams, h2OpenWindowSize)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if ended, _, _, err := readH2Load(conn, h2LoadStreams); err != nil || ended != h2LoadStreams {
		t.Fatalf("server unhealthy after dropped connections: ended %d err %v", ended, err)
	}
}
