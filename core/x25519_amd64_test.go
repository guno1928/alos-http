//go:build linux && amd64

package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"math/big"
	"testing"
)

func withX25519Kernels(t testing.TB, check func(name string)) {
	t.Helper()
	savedADX, savedIFMA := hasADX, hasIFMA
	defer func() { hasADX, hasIFMA = savedADX, savedIFMA }()
	hasADX, hasIFMA = false, false
	check("generic")
	if savedADX {
		hasADX = true
		check("adx")
	}
	if savedIFMA {
		hasIFMA = true
		check("ifma")
	}
}

func checkX25519(t testing.TB, priv, peer [x25519KeyLen]byte) {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		t.Fatal(err)
	}
	public, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		t.Fatal(err)
	}
	want, err := key.ECDH(public)
	if err != nil {
		want = x25519AllZero[:]
	}
	withX25519Kernels(t, func(name string) {
		var got [x25519KeyLen]byte
		if x25519Ladder(&got, &priv, peer[:]); !bytes.Equal(got[:], want) {
			t.Fatalf("%s: priv %x peer %x gave %x, want %x", name, priv, peer, got, want)
		}
	})
}

func x25519EdgeValues() (edges [][x25519KeyLen]byte) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	add := func(v *big.Int) {
		var little [x25519KeyLen]byte
		for i, b := range v.FillBytes(make([]byte, x25519KeyLen)) {
			little[x25519KeyLen-1-i] = b
		}
		edges = append(edges, little)
	}
	for d := int64(-20); d <= 18; d++ {
		add(new(big.Int).Add(prime, big.NewInt(d)))
	}
	for small := range int64(20) {
		add(big.NewInt(small))
	}
	for shift := uint(1); shift < 256; shift++ {
		power := new(big.Int).Lsh(big.NewInt(1), shift)
		add(power)
		add(new(big.Int).Sub(power, big.NewInt(1)))
	}
	add(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)))
	for _, low := range []string{
		"325606250916557431795983626356110631294008115727848805560023387167927233504",
		"39382357235489614581723060781553021112529911719440698176882885853963445705823",
	} {
		v, _ := new(big.Int).SetString(low, 10)
		add(v)
	}
	return edges
}

func TestX25519KernelsMatchStdlib(t *testing.T) {
	var priv, peer [x25519KeyLen]byte
	for range 2000 {
		rand.Read(priv[:])
		rand.Read(peer[:])
		checkX25519(t, priv, peer)
	}
	edges := x25519EdgeValues()
	for i, edge := range edges {
		checkX25519(t, priv, edge)
		checkX25519(t, edge, peer)
		checkX25519(t, edges[len(edges)-1-i], edge)
	}
}

func TestX25519KernelsIterated(t *testing.T) {
	const want = "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
	withX25519Kernels(t, func(name string) {
		k := [x25519KeyLen]byte{9}
		u := k
		for range 1000 {
			var next [x25519KeyLen]byte
			x25519Ladder(&next, &k, u[:])
			u, k = k, next
		}
		if !bytes.Equal(k[:], perfTLSX25519Hex(t, want)) {
			t.Fatalf("%s: %x", name, k)
		}
	})
}

func FuzzFieldArithmetic(f *testing.F) {
	if !hasADX {
		f.Skip("needs ADX")
	}
	all := bytes.Repeat([]byte{0xff}, 64)
	f.Add(all)
	f.Add(append(bytes.Repeat([]byte{0xff}, 32), make([]byte, 32)...))
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	toBig := func(v field64) *big.Int {
		sum := new(big.Int)
		for i := len(v) - 1; i >= 0; i-- {
			sum.Or(sum.Lsh(sum, 64), new(big.Int).SetUint64(v[i]))
		}
		return sum
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 64 {
			return
		}
		load := func(b []byte) field64 {
			v := field64FromBytes(b)
			v[3] |= uint64(b[31]>>7) << 63
			return v
		}
		x, y := load(data), load(data[32:])
		check := func(op string, got field64, want *big.Int) {
			var raw [x25519KeyLen]byte
			got.putBytes(&raw)
			if canonical := toBig(field64FromBytes(raw[:])); canonical.Cmp(want.Mod(want, prime)) != 0 || raw[31]>>7 != 0 {
				t.Fatalf("%s of %x and %x is wrong", op, x, y)
			}
		}
		var product, square field64
		fieldMulADX(&product, &x, &y)
		check("product", product, new(big.Int).Mul(toBig(x), toBig(y)))
		fieldSquareADX(&square, &x, 1)
		check("square", square, new(big.Int).Mul(toBig(x), toBig(x)))
	})
}

func FuzzX25519Kernels(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) >= 2*x25519KeyLen {
			checkX25519(t, [x25519KeyLen]byte(data), [x25519KeyLen]byte(data[x25519KeyLen:]))
		}
	})
}

func BenchmarkX25519Kernels(b *testing.B) {
	priv, peer := [x25519KeyLen]byte{1, 2, 3, 4}, [x25519KeyLen]byte{9}
	withX25519Kernels(b, func(name string) {
		b.Run(name, func(b *testing.B) {
			var shared [x25519KeyLen]byte
			for b.Loop() {
				x25519Ladder(&shared, &priv, peer[:])
			}
		})
	})
	if hasADX {
		b.Run("invert", func(b *testing.B) {
			v := field64{3, 4, 5, 6}
			for b.Loop() {
				v.invert()
			}
		})
	}
}
