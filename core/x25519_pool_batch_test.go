//go:build linux && amd64

package core

import (
	"crypto/ecdh"
	"sync"
	"testing"
)

func TestX25519PoolKeysAreValidAndNeverRepeat(t *testing.T) {
	const workers, keysPerWorker = 8, 400
	detected := hasIFMA
	t.Cleanup(func() { hasIFMA = detected })
	for _, batched := range []bool{detected, false} {
		hasIFMA = batched
		pool := newX25519KeyPool(16)
		var mu sync.Mutex
		seen := map[[x25519KeyLen]byte]bool{}
		var wg sync.WaitGroup
		for worker := range workers {
			wg.Go(func() {
				for i := range keysPerWorker {
					kp, err := pool.Get()
					if err != nil {
						t.Error(err)
						return
					}
					priv, err := ecdh.X25519().NewPrivateKey(kp.priv[:])
					if err != nil || string(priv.PublicKey().Bytes()) != string(kp.pub[:]) {
						t.Errorf("batched %v: the pool handed out a broken key pair", batched)
						return
					}
					mu.Lock()
					if seen[kp.priv] {
						t.Errorf("batched %v: the pool handed out the same key twice", batched)
					}
					seen[kp.priv] = true
					mu.Unlock()
					if worker == 0 && i == keysPerWorker/2 {
						pool.Close()
					}
				}
			})
		}
		wg.Wait()
	}
}
