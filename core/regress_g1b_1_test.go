//go:build linux && amd64

package core

import (
	"testing"
	"time"
)

func Test_GCR_g1b_1_TLS12TicketChainNeverExpires(t *testing.T) {
	const (
		stepAge     = 40 * time.Hour
		steps       = 6
		maxSession  = 7 * 24 * time.Hour
		ticketBody  = 4 + 4 + 2
		suiteRSAGCM = 0xC02F
		serverName  = "example.com"
	)
	clock := time.Unix(1_900_000_000, 0)
	s := &Server{tickets: newTicketCodec(48*time.Hour, func() int64 { return clock.UnixNano() })}
	master := make([]byte, tls12MasterSecretLen)
	for i := range master {
		master[i] = byte(i + 1)
	}
	ticket := s.tickets.seal(&sessionTicket{
		tlsVersion: tlsVersion12,
		suite:      suiteRSAGCM,
		createdMs:  s.tickets.nowMs(),
		secret:     master,
		ems:        true,
		sni:        serverName,
	})
	if ticket == nil {
		t.Fatal("seal failed")
	}
	start := clock
	for i := 0; i < steps; i++ {
		clock = clock.Add(stepAge)
		ch := &ParsedClientHello{ServerName: serverName, CipherSuites: []uint16{suiteRSAGCM}, extendedMasterSecret: true, sessionTicket: ticket}
		r, _, ok := s.acceptTLS12Ticket(ch, keyTypeRSA, clientAuthPolicy{})
		if !ok || r.suite == nil {
			return
		}
		sessionAge := clock.Sub(start)
		if sessionAge > maxSession {
			t.Fatalf("session with the same master secret resumed after %v (step %d); ticket re-issue resets the lifetime and there is no cap on total session age", sessionAge, i+1)
		}
		st := &tls12State{suite: r.suite, ems: r.ticket.ems, sni: serverName, master: r.ticket.secret, peerChain: r.peerChain, resumed: true}
		nst := s.tls12NewSessionTicket(st, "")
		ticket = nst[ticketBody:]
		if len(ticket) == 0 {
			t.Fatal("no ticket re-issued")
		}
	}
}
