//go:build linux && amd64

package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
	"unsafe"

	"github.com/klauspost/cpuid/v2"
)

const (
	gcmBlockLen     = aes.BlockSize
	gcmTagLen       = 16
	gcmNonceLen     = 12
	gcmHashPowers   = 16
	gcmMaxPlaintext = (1<<32 - 2) * gcmBlockLen
	gcmFieldPoly    = 0xc200000000000000
	aesMaxRoundKeys = 15
)

var errGCMOpen = errors.New("cipher: message authentication failed")

var useVAES512 = cpuid.CPU.Supports(cpuid.AVX512F, cpuid.AVX512BW, cpuid.AVX512DQ, cpuid.AVX512VL, cpuid.VAES, cpuid.VPCLMULQDQ, cpuid.BMI2)

var useVAES256 = cpuid.CPU.Supports(cpuid.AVX2, cpuid.VAES, cpuid.VPCLMULQDQ)

type vaesGCMKey struct {
	roundKeys [aesMaxRoundKeys][4]uint32
	rounds    uint64
	_         uint64
	powers    [gcmHashPowers][2]uint64
	_         [3][2]uint64
}

type gcmCall struct {
	counter [gcmBlockLen]byte
	hash    [2]uint64
	lengths [2]uint64
	tag     [gcmTagLen]byte
}

type vaesGCM struct {
	key  vaesGCMKey
	wide bool
}

//go:noescape
func gcmSealAVX512(key *vaesGCMKey, dst, src unsafe.Pointer, n int, call *gcmCall)

//go:noescape
func gcmOpenAVX512(key *vaesGCMKey, dst, src unsafe.Pointer, n int, call *gcmCall)

//go:noescape
func gcmSealAVX2(key *vaesGCMKey, dst, src unsafe.Pointer, n int, call *gcmCall)

//go:noescape
func gcmOpenAVX2(key *vaesGCMKey, dst, src unsafe.Pointer, n int, call *gcmCall)

//go:noescape
func gcmMultiply(hash, power *[2]uint64)

//go:noescape
func aesSubWord(word uint32) uint32

func newAESGCM(key []byte) (cipher.AEAD, error) {
	if (len(key) == 16 || len(key) == 32) && (useVAES512 || useVAES256) && !fips140.Enabled() {
		return newVAESGCM(key, useVAES512), nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newVAESGCM(key []byte, wide bool) *vaesGCM {
	g := &vaesGCM{wide: wide}
	g.key.expand(key)
	var call gcmCall
	g.seal(nil, nil, 0, &call)
	g.key.derivePowers(call.tag)
	return g
}

func (k *vaesGCMKey) expand(key []byte) {
	keyWords := len(key) / 4
	k.rounds = uint64(keyWords + 6)
	words := unsafe.Slice(&k.roundKeys[0][0], 4*(k.rounds+1))
	for i := range keyWords {
		words[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	roundConstant := uint32(1)
	for i := keyWords; i < len(words); i++ {
		word := words[i-1]
		switch {
		case i%keyWords == 0:
			word = bits.RotateLeft32(aesSubWord(word), -8) ^ roundConstant
			roundConstant = roundConstant<<1 ^ roundConstant>>7*0x11b
		case keyWords > 6 && i%keyWords == 4:
			word = aesSubWord(word)
		}
		words[i] = words[i-keyWords] ^ word
	}
}

func (k *vaesGCMKey) derivePowers(hashKey [gcmBlockLen]byte) {
	high, low := binary.BigEndian.Uint64(hashKey[:]), binary.BigEndian.Uint64(hashKey[8:])
	carry := -(high >> 63)
	high, low = high<<1|low>>63, low<<1
	first := [2]uint64{low ^ carry&1, high ^ carry&gcmFieldPoly}
	power := first
	k.powers[gcmHashPowers-1] = first
	for i := gcmHashPowers - 2; i >= 0; i-- {
		gcmMultiply(&power, &first)
		k.powers[i] = power
	}
}

func (g *vaesGCM) seal(dst, src unsafe.Pointer, n int, call *gcmCall) {
	if g.wide {
		gcmSealAVX512(&g.key, dst, src, n, call)
	} else {
		gcmSealAVX2(&g.key, dst, src, n, call)
	}
}

func (g *vaesGCM) open(dst, src unsafe.Pointer, n int, call *gcmCall) {
	if g.wide {
		gcmOpenAVX512(&g.key, dst, src, n, call)
	} else {
		gcmOpenAVX2(&g.key, dst, src, n, call)
	}
}

func (g *vaesGCM) prepare(call *gcmCall, nonce, additionalData []byte, textLen int) {
	if len(nonce) != gcmNonceLen {
		panic("core: incorrect nonce length given to GCM")
	}
	copy(call.counter[:], nonce)
	call.counter[gcmBlockLen-1] = 1
	call.lengths = [2]uint64{uint64(textLen) * 8, uint64(len(additionalData)) * 8}
	for len(additionalData) > 0 {
		var block [gcmBlockLen]byte
		additionalData = additionalData[copy(block[:], additionalData):]
		call.hash[1] ^= binary.BigEndian.Uint64(block[:])
		call.hash[0] ^= binary.BigEndian.Uint64(block[8:])
		gcmMultiply(&call.hash, &g.key.powers[gcmHashPowers-1])
	}
}

func (g *vaesGCM) NonceSize() int { return gcmNonceLen }

func (g *vaesGCM) Overhead() int { return gcmTagLen }

func (g *vaesGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if uint64(len(plaintext)) > gcmMaxPlaintext {
		panic("core: message too large for GCM")
	}
	head, out := extendForAEAD(dst, len(plaintext)+gcmTagLen)
	if overlapsInexactly(out[:len(plaintext)], plaintext) {
		panic("core: invalid buffer overlap in GCM")
	}
	var call gcmCall
	g.prepare(&call, nonce, additionalData, len(plaintext))
	g.seal(unsafe.Pointer(unsafe.SliceData(out)), unsafe.Pointer(unsafe.SliceData(plaintext)), len(plaintext), &call)
	copy(out[len(plaintext):], call.tag[:])
	return head
}

func (g *vaesGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	textLen := len(ciphertext) - gcmTagLen
	if textLen < 0 || uint64(textLen) > gcmMaxPlaintext {
		return nil, errGCMOpen
	}
	text, tag := ciphertext[:textLen], ciphertext[textLen:]
	head, out := extendForAEAD(dst, textLen)
	if overlapsInexactly(out, text) {
		panic("core: invalid buffer overlap in GCM")
	}
	var call gcmCall
	g.prepare(&call, nonce, additionalData, textLen)
	g.open(unsafe.Pointer(unsafe.SliceData(out)), unsafe.Pointer(unsafe.SliceData(text)), textLen, &call)
	if subtle.ConstantTimeCompare(call.tag[:], tag) != 1 {
		clear(out)
		return nil, errGCMOpen
	}
	return head, nil
}

func extendForAEAD(dst []byte, n int) (head, tail []byte) {
	total := len(dst) + n
	if total <= cap(dst) {
		head = dst[:total]
	} else {
		head = make([]byte, total)
		copy(head, dst)
	}
	return head, head[len(dst):]
}

func overlapsInexactly(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 || &a[0] == &b[0] {
		return false
	}
	return uintptr(unsafe.Pointer(&a[0])) <= uintptr(unsafe.Pointer(&b[len(b)-1])) &&
		uintptr(unsafe.Pointer(&b[0])) <= uintptr(unsafe.Pointer(&a[len(a)-1]))
}
