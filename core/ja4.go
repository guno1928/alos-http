//go:build linux && amd64

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

const (
	ja4MaxCount  = 99
	ja4HashChars = 12
	ja4EmptyHash = "000000000000"
	ja4Len       = len("t13d1516h2_") + ja4HashChars + len("_") + ja4HashChars

	tlsExtServerName        = 0x0000
	tlsExtALPN              = 0x0010
	tlsExtSupportedVersions = 0x002b
)

// JA4 returns the JA4 fingerprint of the TLS client that sent this request, for
// example "t13d1516h2_8daaf6152771_e5627efa2ab1". It is empty unless
// Config.JA4Fingerprint is set, and always empty for plain HTTP and HTTP/3.
// Behind a proxy that terminates TLS it identifies that proxy, not the visitor.
func (r *Request) JA4() string { return r.ja4 }

func (ch *ParsedClientHello) ja4() string {
	extensions := ch.extensionTypes[:ch.extensionCount]
	var ciphersBuf [64]uint16
	var hashedBuf [maxClientHelloExtensions]uint16
	var textBuf [1024]byte
	ciphers := appendWithoutGREASE(ciphersBuf[:0], ch.CipherSuites)
	hashed := appendWithoutGREASE(hashedBuf[:0], extensions)
	extensionTotal := len(hashed)
	hashed = slices.DeleteFunc(hashed, func(ext uint16) bool { return ext == tlsExtServerName || ext == tlsExtALPN })
	slices.Sort(ciphers)
	slices.Sort(hashed)

	destination := byte('i')
	if slices.Contains(extensions, tlsExtServerName) {
		destination = 'd'
	}
	var outBuf [ja4Len]byte
	out := append(outBuf[:0], 't')
	out = append(out, ch.ja4Version()...)
	out = append(out, destination)
	out = appendJA4Count(out, len(ciphers))
	out = appendJA4Count(out, extensionTotal)
	out = append(out, ch.ja4ALPN()...)
	out = append(out, '_')
	out = appendJA4Hash(out, appendJA4List(textBuf[:0], ciphers))
	out = append(out, '_')

	text := appendJA4List(textBuf[:0], hashed)
	var schemesBuf [64]uint16
	if schemes := appendWithoutGREASE(schemesBuf[:0], ch.SignatureSchemes); len(schemes) > 0 {
		text = appendJA4List(append(text, '_'), schemes)
	}
	return string(appendJA4Hash(out, text))
}

func (ch *ParsedClientHello) ja4Version() string {
	version := ch.LegacyVersion
	if slices.Contains(ch.extensionTypes[:ch.extensionCount], tlsExtSupportedVersions) {
		version = 0
		for _, offered := range ch.SupportedVersions {
			if !isGREASE(offered) {
				version = max(version, offered)
			}
		}
	}
	switch version {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	}
	return "00"
}

func (ch *ParsedClientHello) ja4ALPN() string {
	if len(ch.ALPNProtos) == 0 || ch.ALPNProtos[0] == "" {
		return "00"
	}
	proto := ch.ALPNProtos[0]
	first, last := proto[0], proto[len(proto)-1]
	if !isASCIIAlphanumeric(first) || !isASCIIAlphanumeric(last) {
		const digits = "0123456789abcdef"
		first, last = digits[first>>4], digits[last&0x0f]
	}
	return string([]byte{first, last})
}

func isASCIIAlphanumeric(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func appendWithoutGREASE(dst, values []uint16) []uint16 {
	for _, v := range values {
		if !isGREASE(v) {
			dst = append(dst, v)
		}
	}
	return dst
}

func appendJA4Count(dst []byte, n int) []byte {
	n = min(n, ja4MaxCount)
	return append(dst, '0'+byte(n/10), '0'+byte(n%10))
}

func appendJA4List(dst []byte, values []uint16) []byte {
	for i, v := range values {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = hex.AppendEncode(dst, []byte{byte(v >> 8), byte(v)})
	}
	return dst
}

func appendJA4Hash(dst, text []byte) []byte {
	if len(text) == 0 {
		return append(dst, ja4EmptyHash...)
	}
	sum := sha256.Sum256(text)
	return hex.AppendEncode(dst, sum[:ja4HashChars/2])
}
