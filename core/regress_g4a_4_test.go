//go:build linux && amd64

package core

import "testing"

func Test_GCR_g4a_4_HpackSizeUpdateMayRegrowToAdvertisedLimit(t *testing.T) {
	var dec hpackDecoder
	dec.init(4096, 65536)
	shrink := []byte{0x20}
	if _, _, err := dec.decode(shrink, nil); err != nil {
		t.Fatalf("shrink to 0: %v", err)
	}
	regrow := []byte{0x3f, 0xe1, 0x1f}
	if _, _, err := dec.decode(regrow, nil); err != nil {
		t.Fatalf("regrow to the advertised 4096 after shrinking to 0 was rejected: %v", err)
	}
}
