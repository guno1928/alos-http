//go:build linux && amd64

package core

import (
	"crypto/rand"
	"encoding/binary"
	"sync"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

const (
	x25519BatchSize     = 8
	x25519BatchLimbs    = 5
	x25519Digits        = 64
	x25519DigitBits     = 4
	x25519BaseTables    = x25519Digits / 2
	x25519TableEntries  = 8
	x25519DoublingsPer8 = 8
)

type x25519Lanes [x25519BatchLimbs][x25519BatchSize]uint64

type x25519AffineCached [3][x25519BatchLimbs]uint64

type x25519BaseTable [x25519TableEntries]x25519AffineCached

type x25519BatchState struct {
	x, y, z, t x25519Lanes
	scratch    [11]x25519Lanes
	digits     [x25519Digits][x25519BatchSize]int8
}

//go:noescape
func x25519BatchMul(out, a, b *x25519Lanes)

//go:noescape
func x25519BatchSquareTimes(out, a *x25519Lanes, n int)

//go:noescape
func x25519BatchAdd(out, a, b *x25519Lanes)

//go:noescape
func x25519BatchSub(out, a, b *x25519Lanes)

//go:noescape
func x25519BatchAddBase(s *x25519BatchState, table *x25519BaseTable, digits *[x25519BatchSize]int8)

func x25519BatchLimbsOf(e *field.Element) (limbs [x25519BatchLimbs]uint64) {
	var words [x25519BatchLimbs]uint64
	for i, b := range e.Bytes() {
		words[i/8] |= uint64(b) << (i % 8 * 8)
	}
	for i := range limbs {
		bit := i * x25519LimbBits
		limbs[i] = words[bit/64] >> (bit % 64)
		if spill := 64 - bit%64; spill < x25519LimbBits {
			limbs[i] |= words[bit/64+1] << spill
		}
		limbs[i] &= x25519LimbMask
	}
	return limbs
}

func x25519CachedPoint(p *edwards25519.Point) x25519AffineCached {
	x, y, z, _ := p.ExtendedCoordinates()
	var zInv, sum, diff, t2d, d2 field.Element
	zInv.Invert(z)
	x.Multiply(x, &zInv)
	y.Multiply(y, &zInv)
	sum.Add(y, x)
	diff.Subtract(y, x)
	d2.Mult32(new(field.Element).One(), 121666)
	d2.Invert(&d2)
	d2.Mult32(&d2, 121665)
	d2.Negate(&d2)
	d2.Add(&d2, &d2)
	t2d.Multiply(x, y)
	t2d.Multiply(&t2d, &d2)
	return x25519AffineCached{x25519BatchLimbsOf(&sum), x25519BatchLimbsOf(&diff), x25519BatchLimbsOf(&t2d)}
}

var x25519BaseTablesOnce = sync.OnceValue(func() *[x25519BaseTables]x25519BaseTable {
	tables := new([x25519BaseTables]x25519BaseTable)
	base := edwards25519.NewGeneratorPoint()
	for i := range tables {
		multiple := new(edwards25519.Point).Set(base)
		for j := range tables[i] {
			tables[i][j] = x25519CachedPoint(multiple)
			multiple.Add(multiple, base)
		}
		for range x25519DoublingsPer8 {
			base.Add(base, base)
		}
	}
	return tables
})

func (s *x25519BatchState) setDigits(lane int, priv *[x25519KeyLen]byte) {
	k := *priv
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	carry := int8(0)
	for i := range s.digits {
		d := int8(k[i/2]>>(i%2*x25519DigitBits)&15) + carry
		if i < len(s.digits)-1 {
			carry = (d + 8) >> x25519DigitBits
			d -= carry << x25519DigitBits
		}
		s.digits[i][lane] = d
	}
	clear(k[:])
}

func (s *x25519BatchState) double() {
	xx, yy, zz2, sum, e, g, f, h := &s.scratch[0], &s.scratch[1], &s.scratch[2], &s.scratch[3], &s.scratch[4], &s.scratch[5], &s.scratch[6], &s.scratch[7]
	x25519BatchSquareTimes(xx, &s.x, 1)
	x25519BatchSquareTimes(yy, &s.y, 1)
	x25519BatchSquareTimes(zz2, &s.z, 1)
	x25519BatchAdd(zz2, zz2, zz2)
	x25519BatchAdd(sum, &s.x, &s.y)
	x25519BatchSquareTimes(sum, sum, 1)
	x25519BatchAdd(h, yy, xx)
	x25519BatchSub(g, yy, xx)
	x25519BatchSub(e, sum, h)
	x25519BatchSub(f, zz2, g)
	x25519BatchMul(&s.x, e, f)
	x25519BatchMul(&s.y, g, h)
	x25519BatchMul(&s.z, f, g)
	x25519BatchMul(&s.t, e, h)
}

func x25519BatchInvert(out, a *x25519Lanes) {
	var a2, a9, a11, a5, a10, a20, a50, a100, t x25519Lanes
	x25519BatchSquareTimes(&a2, a, 1)
	x25519BatchSquareTimes(&t, &a2, 2)
	x25519BatchMul(&a9, &t, a)
	x25519BatchMul(&a11, &a9, &a2)
	x25519BatchSquareTimes(&t, &a11, 1)
	x25519BatchMul(&a5, &t, &a9)
	x25519BatchSquareTimes(&t, &a5, 5)
	x25519BatchMul(&a10, &t, &a5)
	x25519BatchSquareTimes(&t, &a10, 10)
	x25519BatchMul(&a20, &t, &a10)
	x25519BatchSquareTimes(&t, &a20, 20)
	x25519BatchMul(&t, &t, &a20)
	x25519BatchSquareTimes(&t, &t, 10)
	x25519BatchMul(&a50, &t, &a10)
	x25519BatchSquareTimes(&t, &a50, 50)
	x25519BatchMul(&a100, &t, &a50)
	x25519BatchSquareTimes(&t, &a100, 100)
	x25519BatchMul(&t, &t, &a100)
	x25519BatchSquareTimes(&t, &t, 50)
	x25519BatchMul(&t, &t, &a50)
	x25519BatchSquareTimes(&t, &t, 5)
	x25519BatchMul(out, &t, &a11)
}

func (l *x25519Lanes) encode(lane int, out *[x25519KeyLen]byte) {
	var v [x25519BatchLimbs]uint64
	for i := range v {
		v[i] = l[i][lane]
	}
	for range 2 {
		for i := range x25519BatchLimbs - 1 {
			v[i+1] += v[i] >> x25519LimbBits
			v[i] &= x25519LimbMask
		}
		v[0] += 19 * (v[4] >> x25519LimbBits)
		v[4] &= x25519LimbMask
	}
	q := (v[0] + 19) >> x25519LimbBits
	for i := 1; i < x25519BatchLimbs; i++ {
		q = (v[i] + q) >> x25519LimbBits
	}
	v[0] += 19 * q
	for i := range x25519BatchLimbs - 1 {
		v[i+1] += v[i] >> x25519LimbBits
		v[i] &= x25519LimbMask
	}
	v[4] &= x25519LimbMask
	binary.LittleEndian.PutUint64(out[0:], v[0]|v[1]<<51)
	binary.LittleEndian.PutUint64(out[8:], v[1]>>13|v[2]<<38)
	binary.LittleEndian.PutUint64(out[16:], v[2]>>26|v[3]<<25)
	binary.LittleEndian.PutUint64(out[24:], v[3]>>39|v[4]<<12)
}

func x25519BatchPublic(keys *[x25519BatchSize]x25519Keypair) {
	tables := x25519BaseTablesOnce()
	var s x25519BatchState
	for lane := range keys {
		s.setDigits(lane, &keys[lane].priv)
		s.y[0][lane], s.z[0][lane] = 1, 1
	}
	for i := 1; i < x25519Digits; i += 2 {
		x25519BatchAddBase(&s, &tables[i/2], &s.digits[i])
	}
	for range x25519DigitBits {
		s.double()
	}
	for i := 0; i < x25519Digits; i += 2 {
		x25519BatchAddBase(&s, &tables[i/2], &s.digits[i])
	}
	var num, den x25519Lanes
	x25519BatchAdd(&num, &s.z, &s.y)
	x25519BatchSub(&den, &s.z, &s.y)
	x25519BatchInvert(&den, &den)
	x25519BatchMul(&num, &num, &den)
	for lane := range keys {
		num.encode(lane, &keys[lane].pub)
	}
	s = x25519BatchState{}
}

func generateX25519Batch(keys *[x25519BatchSize]x25519Keypair) error {
	var seed [x25519BatchSize * x25519KeyLen]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	for lane := range keys {
		copy(keys[lane].priv[:], seed[lane*x25519KeyLen:])
	}
	clear(seed[:])
	x25519BatchPublic(keys)
	return nil
}
