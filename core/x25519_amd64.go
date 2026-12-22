//go:build linux && amd64

package core

import (
	"encoding/binary"
	"math/bits"

	"golang.org/x/sys/cpu"
)

const (
	x25519LimbBits = 51
	x25519LimbMask = 1<<x25519LimbBits - 1
	x25519TopBit   = 1 << 63
	x25519Fold     = 19
)

var hasADX = cpu.X86.HasADX && cpu.X86.HasBMI2

var hasIFMA = hasAVX512 && hasADX && cpu.X86.HasAVX512IFMA

type field64 [4]uint64

type field51 [5]uint64

type ladderPoint[T field64 | field51] struct {
	x, z T
}

//go:noescape
func x25519LadderIFMA(out *ladderPoint[field51], u *field51, scalar *[x25519KeyLen]byte)

//go:noescape
func x25519LadderADX(out *ladderPoint[field64], u *field64, scalar *[x25519KeyLen]byte)

//go:noescape
func fieldMulADX(out, x, y *field64)

//go:noescape
func fieldSquareADX(out, x *field64, times uint64)

func x25519SIMD(dst, clamped *[x25519KeyLen]byte, u []byte) {
	point := field64FromBytes(u)
	var result ladderPoint[field64]
	if hasIFMA {
		var wide ladderPoint[field51]
		limbs := point.to51()
		x25519LadderIFMA(&wide, &limbs, clamped)
		result.x, result.z = wide.x.to64(), wide.z.to64()
	} else {
		x25519LadderADX(&result, &point, clamped)
	}
	result.z.invert()
	fieldMulADX(&result.x, &result.x, &result.z)
	result.x.putBytes(dst)
}

func field64FromBytes(b []byte) (f field64) {
	for i := range f {
		f[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	f[3] &^= x25519TopBit
	return f
}

func (f *field64) to51() field51 {
	return field51{
		f[0] & x25519LimbMask,
		(f[0]>>51 | f[1]<<13) & x25519LimbMask,
		(f[1]>>38 | f[2]<<26) & x25519LimbMask,
		(f[2]>>25 | f[3]<<39) & x25519LimbMask,
		f[3] >> 12,
	}
}

func (f *field51) to64() (out field64) {
	var carry uint64
	out[0], carry = bits.Add64(f[0], f[1]<<51, 0)
	out[1], carry = bits.Add64(f[1]>>13, f[2]<<38, carry)
	out[2], carry = bits.Add64(f[2]>>26, f[3]<<25, carry)
	out[3], _ = bits.Add64(f[3]>>39, f[4]<<12, carry)
	return out
}

func (f *field64) putBytes(dst *[x25519KeyLen]byte) {
	r := *f
	r[3] &^= x25519TopBit
	r.addSmall((f[3] >> 63) * x25519Fold)
	reduced := r
	reduced.addSmall(x25519Fold)
	useReduced := -(reduced[3] >> 63)
	reduced[3] &^= x25519TopBit
	for i := range r {
		binary.LittleEndian.PutUint64(dst[i*8:], r[i]^useReduced&(r[i]^reduced[i]))
	}
}

func (f *field64) addSmall(v uint64) {
	var carry uint64
	f[0], carry = bits.Add64(f[0], v, 0)
	f[1], carry = bits.Add64(f[1], 0, carry)
	f[2], carry = bits.Add64(f[2], 0, carry)
	f[3] += carry
}

func (f *field64) invert() {
	var z2, z9, z11, t, z5, z10, z20, z50, z100 field64
	z := *f
	fieldSquareADX(&z2, &z, 1)
	fieldSquareADX(&t, &z2, 2)
	fieldMulADX(&z9, &t, &z)
	fieldMulADX(&z11, &z9, &z2)
	fieldSquareADX(&t, &z11, 1)
	fieldMulADX(&z5, &t, &z9)
	fieldSquareADX(&t, &z5, 5)
	fieldMulADX(&z10, &t, &z5)
	fieldSquareADX(&t, &z10, 10)
	fieldMulADX(&z20, &t, &z10)
	fieldSquareADX(&t, &z20, 20)
	fieldMulADX(&t, &t, &z20)
	fieldSquareADX(&t, &t, 10)
	fieldMulADX(&z50, &t, &z10)
	fieldSquareADX(&t, &z50, 50)
	fieldMulADX(&z100, &t, &z50)
	fieldSquareADX(&t, &z100, 100)
	fieldMulADX(&t, &t, &z100)
	fieldSquareADX(&t, &t, 50)
	fieldMulADX(&t, &t, &z50)
	fieldSquareADX(&t, &t, 5)
	fieldMulADX(f, &t, &z11)
}
