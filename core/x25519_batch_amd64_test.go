//go:build linux && amd64

package core

import (
	"crypto/ecdh"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/guno1928/turbo"
)

func requireIFMA(t testing.TB) {
	if !hasIFMA {
		t.Skip("this CPU has no AVX-512 IFMA")
	}
}

func TestX25519BatchMatchesTheStandardLibrary(t *testing.T) {
	requireIFMA(t)
	edges := [][x25519KeyLen]byte{{}, {0: 1}, {31: 0xff}}
	for _, fill := range []byte{0xff, 0x88, 0x77, 0x80, 0x08, 0x0f, 0xf0} {
		var k [x25519KeyLen]byte
		for i := range k {
			k[i] = fill
		}
		edges = append(edges, k)
	}
	const batches = 4000
	for round := range batches {
		var keys [x25519BatchSize]x25519Keypair
		for lane := range keys {
			if n := round*x25519BatchSize + lane; n < len(edges) {
				keys[lane].priv = edges[n]
			} else {
				rand.Read(keys[lane].priv[:])
			}
		}
		x25519BatchPublic(&keys)
		for lane := range keys {
			priv, err := ecdh.X25519().NewPrivateKey(keys[lane].priv[:])
			if err != nil {
				t.Fatal(err)
			}
			if want := priv.PublicKey().Bytes(); string(want) != string(keys[lane].pub[:]) {
				t.Fatalf("round %d lane %d private %x: got %x, want %x", round, lane, keys[lane].priv, keys[lane].pub, want)
			}
		}
	}
}

func BenchmarkX25519KeygenBatch(b *testing.B) {
	requireIFMA(b)
	var keys [x25519BatchSize]x25519Keypair
	b.ReportAllocs()
	for b.Loop() {
		if err := generateX25519Batch(&keys); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*x25519BatchSize), "ns/key")
}

func laneValue(l *x25519Lanes, lane int) *big.Int {
	v := new(big.Int)
	for i := x25519BatchLimbs - 1; i >= 0; i-- {
		v.Lsh(v, x25519LimbBits)
		v.Add(v, new(big.Int).SetUint64(l[i][lane]))
	}
	return v
}

func TestX25519BatchArithmeticAtTheLimits(t *testing.T) {
	requireIFMA(t)
	const largestCarried = 1<<x25519LimbBits + 1<<16
	limbs := []uint64{0, 1, 18, 19, x25519LimbMask - 19, x25519LimbMask - 18, x25519LimbMask, x25519LimbMask + 1, largestCarried}
	random := func() (l x25519Lanes) {
		for i := range l {
			for lane := range l[i] {
				if turbo.Intn(3) == 0 {
					l[i][lane] = turbo.Uint64n(largestCarried + 1)
				} else {
					l[i][lane] = limbs[turbo.Intn(len(limbs))]
				}
			}
		}
		return l
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	for round := range 40_000 {
		a, b := random(), random()
		if round == 0 {
			for i := range a {
				for lane := range a[i] {
					a[i][lane], b[i][lane] = largestCarried, largestCarried
				}
			}
		}
		var sum, diff, product, squares, inverse x25519Lanes
		x25519BatchAdd(&sum, &a, &b)
		x25519BatchSub(&diff, &a, &b)
		x25519BatchMul(&product, &a, &b)
		x25519BatchSquareTimes(&squares, &a, 3)
		checkInverse := round%200 == 0
		if checkInverse {
			x25519BatchInvert(&inverse, &a)
		}
		for lane := range x25519BatchSize {
			x, y := laneValue(&a, lane), laneValue(&b, lane)
			check := func(name string, got *x25519Lanes, want *big.Int) {
				t.Helper()
				want.Mod(want, p)
				for i := range got {
					if got[i][lane] > largestCarried {
						t.Fatalf("%s: limb %d is %#x, above the size the next step accepts", name, i, got[i][lane])
					}
				}
				if v := laneValue(got, lane); v.Mod(v, p).Cmp(want) != 0 {
					t.Fatalf("%s: %x and %x gave %x, want %x", name, x, y, v, want)
				}
				var encoded [x25519KeyLen]byte
				got.encode(lane, &encoded)
				for i, j := 0, len(encoded)-1; i < j; i, j = i+1, j-1 {
					encoded[i], encoded[j] = encoded[j], encoded[i]
				}
				if v := new(big.Int).SetBytes(encoded[:]); v.Cmp(want) != 0 {
					t.Fatalf("%s: encoded as %x, want %x", name, v, want)
				}
			}
			check("add", &sum, new(big.Int).Add(x, y))
			check("subtract", &diff, new(big.Int).Sub(x, y))
			check("multiply", &product, new(big.Int).Mul(x, y))
			check("square three times", &squares, new(big.Int).Exp(x, big.NewInt(8), p))
			if checkInverse {
				check("invert", &inverse, new(big.Int).Exp(x, new(big.Int).Sub(p, big.NewInt(2)), p))
			}
		}
	}
}

func TestX25519BatchTableIsExact(t *testing.T) {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	d := new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), p))
	value := func(l [x25519BatchLimbs]uint64) *big.Int {
		v := new(big.Int)
		for i := x25519BatchLimbs - 1; i >= 0; i-- {
			if l[i] > x25519LimbMask {
				t.Fatalf("table limb %#x is too large", l[i])
			}
			v.Add(v.Lsh(v, x25519LimbBits), new(big.Int).SetUint64(l[i]))
		}
		return v
	}
	half := new(big.Int).ModInverse(big.NewInt(2), p)
	for i, table := range x25519BaseTablesOnce() {
		for j, entry := range table {
			sum, diff := value(entry[0]), value(entry[1])
			y := new(big.Int).Mul(new(big.Int).Add(sum, diff), half)
			x := new(big.Int).Mul(new(big.Int).Sub(sum, diff), half)
			y.Mod(y, p)
			x.Mod(x, p)
			xx, yy := new(big.Int).Mul(x, x), new(big.Int).Mul(y, y)
			left := new(big.Int).Sub(yy, xx)
			right := new(big.Int).Add(big.NewInt(1), new(big.Int).Mul(d, new(big.Int).Mod(new(big.Int).Mul(xx, yy), p)))
			if left.Sub(left, right).Mod(left, p).Sign() != 0 {
				t.Fatalf("table %d entry %d is not on the curve", i, j)
			}
			want := new(big.Int).Mul(new(big.Int).Mul(big.NewInt(2), d), new(big.Int).Mul(x, y))
			if want.Mod(want, p).Cmp(value(entry[2])) != 0 {
				t.Fatalf("table %d entry %d has a wrong product term", i, j)
			}
		}
	}
}
