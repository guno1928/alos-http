//go:build linux && amd64

package core

import "testing"

const h2UnknownFrameType byte = 0x7f

func TestH2UnknownFrameFloodIsRateLimited(t *testing.T) {
	addr := startH2FixServer(t, nil, nil)
	rc := h2RawDial(t, addr, nil)
	var flood []byte
	for range h2MaxCtrlPerWindow + 2 {
		flood = appendH2Frame(flood, h2UnknownFrameType, 0, 0, nil)
	}
	rc.writeRaw(flood)
	_ = rc.conn.SetReadDeadline(wallDeadline(h2FixCeiling))
	code, err := rc.awaitGoAway()
	if err != nil {
		t.Fatalf("%d frames of an unknown type drew no GOAWAY: %v", h2MaxCtrlPerWindow+2, err)
	}
	if code != H2ErrEnhanceYourCalm {
		t.Fatalf("GOAWAY code = %d, want ENHANCE_YOUR_CALM", code)
	}
}
