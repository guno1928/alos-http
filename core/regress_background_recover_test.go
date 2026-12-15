//go:build linux && amd64

package core

import "testing"

func TestBackgroundGoroutinePanicIsRecovered(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer recoverBackground()
		panic("background goroutine panic")
	}()
	<-done
	var s *Server
	func() {
		defer s.recoverBackground()
		panic("server background panic")
	}()
}
