//go:build linux && amd64

package core

import (
	"encoding/binary"
	"testing"
)

func TestH2FramesOnWrongStreamStateAreRejected(t *testing.T) {
	get := func(rc *h2RawConn, streamID uint32) {
		rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, streamID, h2FixRequestBlock("GET", "/fast"))
		rc.awaitStreamEnd(streamID)
	}
	increment := []byte{0, 0, 0, 1}
	cases := []struct {
		name string
		want uint32
		send func(rc *h2RawConn)
	}{
		{"data on idle stream", H2ErrProtocol, func(rc *h2RawConn) { rc.write(H2FrameData, 0, 1, []byte("a")) }},
		{"reset of idle stream", H2ErrProtocol, func(rc *h2RawConn) { rc.write(H2FrameRSTStream, 0, 1, increment) }},
		{"window update on idle stream", H2ErrProtocol, func(rc *h2RawConn) { rc.write(H2FrameWindowUpdate, 0, 1, increment) }},
		{"data on finished stream", H2ErrStreamClosed, func(rc *h2RawConn) { get(rc, 1); rc.write(H2FrameData, 0, 1, []byte("a")) }},
		{"headers on finished stream", H2ErrStreamClosed, func(rc *h2RawConn) {
			get(rc, 1)
			rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, 1, h2FixRequestBlock("GET", "/fast"))
		}},
		{"decreasing stream id", H2ErrProtocol, func(rc *h2RawConn) {
			get(rc, 5)
			rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, 3, h2FixRequestBlock("GET", "/fast"))
		}},
		{"self dependency", H2ErrProtocol, func(rc *h2RawConn) {
			rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream|H2FlagPriority, 1, append([]byte{0, 0, 0, 1, 9}, h2FixRequestBlock("GET", "/fast")...))
		}},
		{"data padding too long", H2ErrProtocol, func(rc *h2RawConn) {
			rc.write(H2FrameHeaders, H2FlagEndHeaders, 1, h2FixRequestBlock("POST", "/fast"))
			rc.write(H2FrameData, H2FlagPadded, 1, []byte{9, 'a'})
		}},
		{"enable push out of range", H2ErrProtocol, func(rc *h2RawConn) { rc.write(H2FrameSettings, 0, 0, []byte{0, 2, 0, 0, 0, 2}) }},
	}
	for _, overTLS := range []bool{false, true} {
		addr := startH2IdleReapServer(t, overTLS)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rc := dialH2RawMaybeTLS(t, addr, overTLS)
				tc.send(rc)
				for {
					f, err := rc.tryRead()
					if err != nil {
						t.Fatalf("tls=%v: connection ended without GOAWAY: %v", overTLS, err)
					}
					if f.typ == H2FrameGoAway {
						if code := binary.BigEndian.Uint32(f.payload[4:8]); code != tc.want {
							t.Fatalf("tls=%v: GOAWAY code %d, want %d", overTLS, code, tc.want)
						}
						return
					}
				}
			})
		}
	}
}

func TestH2TracksOnlyItsOwnRecentResets(t *testing.T) {
	var closed h2ClosedStreams
	if closed.mayStillReceive(1) {
		t.Fatal("untouched stream reported as reset by the server")
	}
	closed.noteReset(1)
	if !closed.mayStillReceive(1) || closed.mayStillReceive(3) {
		t.Fatal("reset tracking does not match the noted stream")
	}
	for id := uint32(3); id < 3+2*h2TrackedResets; id += 2 {
		closed.noteReset(id)
	}
	if !closed.mayStillReceive(1) {
		t.Fatal("a reset older than the ring must stay tolerated")
	}
}
