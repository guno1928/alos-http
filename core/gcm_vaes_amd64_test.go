//go:build linux && amd64

package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"math/rand/v2"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func gcmKernels(t testing.TB) map[string]bool {
	t.Helper()
	kernels := map[string]bool{}
	if useVAES512 {
		kernels["avx512"] = true
	}
	if useVAES256 {
		kernels["avx2"] = false
	}
	if len(kernels) == 0 {
		t.Skip("this CPU has no VAES")
	}
	return kernels
}

func stdGCM(t testing.TB, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

func guardedBuffer(t testing.TB, size int) []byte {
	t.Helper()
	page := unix.Getpagesize()
	inner := (size + page - 1) / page * page
	region, err := unix.Mmap(-1, 0, inner+2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Munmap(region) })
	for _, guard := range [][]byte{region[:page], region[page+inner:]} {
		if err := unix.Mprotect(guard, unix.PROT_NONE); err != nil {
			t.Fatal(err)
		}
	}
	return region[page : page+inner]
}

func checkGCM(t *testing.T, wide bool, key, nonce, text, aad []byte) {
	t.Helper()
	gcm := newVAESGCM(key, wide)
	want := stdGCM(t, key).Seal(nil, nonce, text, aad)
	if got := gcm.Seal(nil, nonce, text, aad); !bytes.Equal(got, want) {
		t.Fatalf("seal of %d bytes, %d aad, %d byte key differs from crypto/cipher", len(text), len(aad), len(key))
	}
	inPlace := append(make([]byte, 0, len(want)), text...)
	if got := gcm.Seal(inPlace[:0], nonce, inPlace, aad); !bytes.Equal(got, want) {
		t.Fatalf("in-place seal of %d bytes differs", len(text))
	}
	if got, err := gcm.Open([]byte("head"), nonce, want, aad); err != nil || !bytes.Equal(got, append([]byte("head"), text...)) {
		t.Fatalf("open of %d bytes: err %v", len(text), err)
	}
	if got, err := gcm.Open(inPlace[:0], nonce, want, aad); err != nil || !bytes.Equal(got, text) {
		t.Fatalf("open into a used buffer, %d bytes: err %v", len(text), err)
	}
	damaged := bytes.Clone(want)
	damaged[len(aad)%len(damaged)] ^= 1 << (len(text) % 8)
	if _, err := gcm.Open(damaged[:0], nonce, damaged, aad); err == nil {
		t.Fatalf("damaged message of %d bytes accepted", len(text))
	}
	for i, b := range damaged[:len(text)] {
		if b != 0 {
			t.Fatalf("rejected plaintext byte %d was left readable", i)
		}
	}
}

func TestVAESGCMMatchesStandardLibrary(t *testing.T) {
	for name, wide := range gcmKernels(t) {
		for _, keyLen := range []int{16, 32} {
			t.Run(name+"/"+strconv.Itoa(8*keyLen), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(1, uint64(keyLen)))
				for n := 0; n <= 1100; n++ {
					checkGCM(t, wide, randomBytes(rng, keyLen), randomBytes(rng, 12), randomBytes(rng, n), randomBytes(rng, n%50))
				}
				for _, n := range []int{4096, 16384, 16385, 65551, 1<<20 + 7} {
					checkGCM(t, wide, randomBytes(rng, keyLen), randomBytes(rng, 12), randomBytes(rng, n), randomBytes(rng, 5))
				}
			})
		}
	}
}

func TestVAESGCMStaysInsideItsBuffers(t *testing.T) {
	const most = 600
	src, dst := guardedBuffer(t, most+gcmTagLen), guardedBuffer(t, most+gcmTagLen)
	key, nonce := make([]byte, 16), make([]byte, 12)
	std := stdGCM(t, key)
	for name, wide := range gcmKernels(t) {
		t.Run(name, func(t *testing.T) {
			gcm := newVAESGCM(key, wide)
			for n := range most {
				for _, atEnd := range []bool{false, true} {
					in, out := src[:n], dst[:0:n+gcmTagLen]
					if atEnd {
						in, out = src[len(src)-n:], dst[len(dst)-n-gcmTagLen:][:0]
					}
					want := std.Seal(nil, nonce, in, nil)
					sealed := gcm.Seal(out, nonce, in, nil)
					if !bytes.Equal(sealed, want) {
						t.Fatalf("%d bytes, at end %v: wrong output", n, atEnd)
					}
					if opened, err := gcm.Open(sealed[:0], nonce, sealed, nil); err != nil || !bytes.Equal(opened, in) {
						t.Fatalf("%d bytes, at end %v: open failed: %v", n, atEnd, err)
					}
				}
			}
		})
	}
}

func TestVAESGCMDoesNotAllocate(t *testing.T) {
	text, nonce, aad := make([]byte, 1000), make([]byte, 12), make([]byte, 5)
	for name, wide := range gcmKernels(t) {
		var gcm cipher.AEAD = newVAESGCM(make([]byte, 16), wide)
		sealed := make([]byte, 0, len(text)+gcmTagLen)
		opened := make([]byte, 0, len(text))
		if allocs := testing.AllocsPerRun(100, func() {
			sealed = gcm.Seal(sealed[:0], nonce, text, aad)
			if _, err := gcm.Open(opened, nonce, sealed, aad); err != nil {
				t.Fatal(err)
			}
		}); allocs != 0 {
			t.Errorf("%s: %v allocations", name, allocs)
		}
	}
}

func FuzzVAESGCM(f *testing.F) {
	f.Add([]byte("0123456789abcdef"), []byte("nonce nonce!"), []byte("text"), []byte("aad"))
	f.Fuzz(func(t *testing.T, key, nonce, text, aad []byte) {
		if len(key) < 16 || len(nonce) < 12 {
			return
		}
		size := 16
		if len(key) >= 32 {
			size = 32
		}
		for _, wide := range gcmKernels(t) {
			checkGCM(t, wide, key[:size], nonce[:12], text, aad)
		}
	})
}

func BenchmarkGCM(b *testing.B) {
	key, nonce, aad := make([]byte, 16), make([]byte, 12), make([]byte, 5)
	engines := map[string]cipher.AEAD{"std": stdGCM(b, key)}
	for name, wide := range gcmKernels(b) {
		engines[name] = newVAESGCM(key, wide)
	}
	for _, name := range []string{"std", "avx2", "avx512"} {
		gcm := engines[name]
		if gcm == nil {
			continue
		}
		for _, n := range []int{16, 64, 100, 256, 1024, 4096, 16384} {
			text := make([]byte, n)
			sealed := make([]byte, 0, n+gcmTagLen)
			b.Run("seal/"+strconv.Itoa(n)+"/"+name, func(b *testing.B) {
				b.SetBytes(int64(n))
				for b.Loop() {
					sealed = gcm.Seal(sealed[:0], nonce, text, aad)
				}
			})
			b.Run("open/"+strconv.Itoa(n)+"/"+name, func(b *testing.B) {
				b.SetBytes(int64(n))
				for b.Loop() {
					_, _ = gcm.Open(text[:0], nonce, sealed, aad)
				}
			})
		}
		b.Run("setup/"+name, func(b *testing.B) {
			for b.Loop() {
				if name == "std" {
					stdGCM(b, key)
				} else {
					newVAESGCM(key, name == "avx512")
				}
			}
		})
	}
}
