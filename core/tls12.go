//go:build linux && amd64

package core

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"hash"

	"golang.org/x/crypto/chacha20poly1305"
)

func tls12PRF(newHash func() hash.Hash, secret, label, seed []byte, length int) []byte {
	m := acquireTLSHMAC(newHash, secret)
	if m == nil {
		return tls12PRFGeneric(newHash, bytes.Clone(secret), bytes.Clone(label), bytes.Clone(seed), length)
	}
	out := make([]byte, 0, length+len(m.sum))
	var aBuf [sha512.Size]byte
	m.write(label)
	m.write(seed)
	a := m.sumTo(aBuf[:0])
	for {
		m.restart()
		m.write(a)
		m.write(label)
		m.write(seed)
		out = m.sumTo(out)
		if len(out) >= length {
			break
		}
		m.restart()
		m.write(a)
		a = m.sumTo(aBuf[:0])
	}
	m.release()
	clear(aBuf[:])
	return out[:length]
}

func tls12PRFGeneric(newHash func() hash.Hash, secret, label, seed []byte, length int) []byte {
	labelSeed := make([]byte, 0, len(label)+len(seed))
	labelSeed = append(labelSeed, label...)
	labelSeed = append(labelSeed, seed...)

	out := make([]byte, 0, length)
	a := labelSeed
	for len(out) < length {
		h := hmac.New(newHash, secret)
		h.Write(a)
		a = h.Sum(nil)

		h2 := hmac.New(newHash, secret)
		h2.Write(a)
		h2.Write(labelSeed)
		out = append(out, h2.Sum(nil)...)
	}
	return out[:length]
}

func tls12MasterSecret(newHash func() hash.Hash, pms, clientRandom, serverRandom []byte) []byte {
	seed := make([]byte, 0, 64)
	seed = append(seed, clientRandom...)
	seed = append(seed, serverRandom...)
	return tls12PRF(newHash, pms, []byte("master secret"), seed, 48)
}

func tls12ExtendedMasterSecret(newHash func() hash.Hash, pms, sessionHash []byte) []byte {
	return tls12PRF(newHash, pms, []byte("extended master secret"), sessionHash, 48)
}

func tls12KeyBlock(newHash func() hash.Hash, master, clientRandom, serverRandom []byte, keyLen, ivLen int) (cwk, swk, civ, siv []byte) {
	seed := make([]byte, 0, 64)
	seed = append(seed, serverRandom...)
	seed = append(seed, clientRandom...)
	kb := tls12PRF(newHash, master, []byte("key expansion"), seed, 2*keyLen+2*ivLen)
	off := 0
	cwk = kb[off : off+keyLen]
	off += keyLen
	swk = kb[off : off+keyLen]
	off += keyLen
	civ = kb[off : off+ivLen]
	off += ivLen
	siv = kb[off : off+ivLen]
	return
}

func tls12Finished(newHash func() hash.Hash, master []byte, label string, transcriptHash []byte) []byte {
	return tls12PRF(newHash, master, []byte(label), transcriptHash, 12)
}

type tls12KeyType uint8

const (
	keyTypeECDSA tls12KeyType = iota
	keyTypeRSA
)

type tls12Suite struct {
	id       uint16
	keyType  tls12KeyType
	keyLen   int
	ivLen    int
	newHash  func() hash.Hash
	aead     func(key []byte) (cipher.AEAD, error)
	isChaCha bool
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

var tls12Suites = []tls12Suite{
	{0xC02B, keyTypeECDSA, 16, 4, sha256.New, newGCM, false},
	{0xC02F, keyTypeRSA, 16, 4, sha256.New, newGCM, false},
	{0xCCA9, keyTypeECDSA, 32, 12, sha256.New, chacha20poly1305.New, true},
	{0xCCA8, keyTypeRSA, 32, 12, sha256.New, chacha20poly1305.New, true},
	{0xC02C, keyTypeECDSA, 32, 4, sha512.New384, newGCM, false},
	{0xC030, keyTypeRSA, 32, 4, sha512.New384, newGCM, false},
}

func negotiateTLS12Suite(clientIDs []uint16, kt tls12KeyType) *tls12Suite {
	for i := range tls12Suites {
		if tls12Suites[i].keyType != kt {
			continue
		}
		for _, cid := range clientIDs {
			if tls12Suites[i].id == cid {
				return &tls12Suites[i]
			}
		}
	}
	return nil
}

type tls12Curve uint16

const (
	curveP256   tls12Curve = 0x0017
	curveX25519 tls12Curve = 0x001d
)

func ecdhCurve(c tls12Curve) (ecdh.Curve, bool) {
	switch c {
	case curveP256:
		return ecdh.P256(), true
	case curveX25519:
		return ecdh.X25519(), true
	}
	return nil, false
}

func tls12GenerateECDHE(c tls12Curve) (*ecdh.PrivateKey, []byte, error) {
	curve, ok := ecdhCurve(c)
	if !ok {
		return nil, nil, errors.New("unsupported curve")
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func tls12ECDHEShared(c tls12Curve, priv *ecdh.PrivateKey, peer []byte) ([]byte, bool) {
	curve, ok := ecdhCurve(c)
	if !ok {
		return nil, false
	}
	peerPub, err := curve.NewPublicKey(peer)
	if err != nil {
		return nil, false
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, false
	}
	return shared, true
}

type tls12AEAD struct {
	aead     cipher.AEAD
	iv       []byte
	seq      uint64
	isChaCha bool
	nonceBuf [tls12NonceLen]byte
	aadBuf   [tls12AADLen]byte
}

const (
	tls12RecordHeaderLen  = 5
	tls12ExplicitNonceLen = 8
	tls12NonceLen         = 12
	tls12AADLen           = 13
)

func (c *tls12AEAD) putAAD(b *[tls12AADLen]byte, seq uint64, typ byte, ptLen int) []byte {
	binary.BigEndian.PutUint64(b[0:8], seq)
	b[8] = typ
	b[9] = 0x03
	b[10] = 0x03
	binary.BigEndian.PutUint16(b[11:13], uint16(ptLen))
	return b[:]
}

func (c *tls12AEAD) putNonce(n *[tls12NonceLen]byte, seq uint64) []byte {
	if c.isChaCha {
		copy(n[:], c.iv)
		var s [8]byte
		binary.BigEndian.PutUint64(s[:], seq)
		for i := 0; i < 8; i++ {
			n[4+i] ^= s[i]
		}
		return n[:]
	}
	copy(n[0:4], c.iv)
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n[:]
}

func (c *tls12AEAD) recordPrefixLen() int {
	if c.isChaCha {
		return tls12RecordHeaderLen
	}
	return tls12RecordHeaderLen + tls12ExplicitNonceLen
}

func (c *tls12AEAD) sealInPlace(dst []byte, hdr int, typ byte) []byte {
	start := hdr + c.recordPrefixLen()
	plaintext := dst[start:]
	seq := c.seq
	c.seq++
	nonce := c.putNonce(&c.nonceBuf, seq)
	aad := c.putAAD(&c.aadBuf, seq, typ, len(plaintext))
	fragLen := start - hdr - tls12RecordHeaderLen + len(plaintext) + c.aead.Overhead()
	dst[hdr] = typ
	dst[hdr+1] = 0x03
	dst[hdr+2] = 0x03
	dst[hdr+3] = byte(fragLen >> 8)
	dst[hdr+4] = byte(fragLen)
	if !c.isChaCha {
		binary.BigEndian.PutUint64(dst[hdr+tls12RecordHeaderLen:start], seq)
	}
	sealed := c.aead.Seal(plaintext[:0], nonce, plaintext, aad)
	return dst[:start+len(sealed)]
}

func (c *tls12AEAD) seal(typ byte, plaintext []byte) []byte {
	return c.sealTo(nil, typ, plaintext)
}

func (c *tls12AEAD) sealTo(dst []byte, typ byte, plaintext []byte) []byte {
	seq := c.seq
	c.seq++
	nonce := c.putNonce(&c.nonceBuf, seq)
	aad := c.putAAD(&c.aadBuf, seq, typ, len(plaintext))

	fragLen := len(plaintext) + c.aead.Overhead()
	if !c.isChaCha {
		fragLen += tls12ExplicitNonceLen
	}
	dst = growSlice(dst, tls12RecordHeaderLen+fragLen)
	dst = append(dst, typ, 0x03, 0x03, byte(fragLen>>8), byte(fragLen))
	if !c.isChaCha {
		var explicit [tls12ExplicitNonceLen]byte
		binary.BigEndian.PutUint64(explicit[:], seq)
		dst = append(dst, explicit[:]...)
	}
	return c.aead.Seal(dst, nonce, plaintext, aad)
}

func growSlice(b []byte, n int) []byte {
	if cap(b)-len(b) >= n {
		return b
	}
	grown := make([]byte, len(b), 2*cap(b)+n)
	copy(grown, b)
	return grown
}

func (c *tls12AEAD) open(record []byte) (byte, []byte, bool) {
	if len(record) < 5 {
		return 0, nil, false
	}
	typ := record[0]
	fragLen := int(record[3])<<8 | int(record[4])
	if len(record) < 5+fragLen {
		return 0, nil, false
	}
	fragment := record[5 : 5+fragLen]
	seq := c.seq

	var nonce, ct []byte
	if c.isChaCha {
		nonce = c.putNonce(&c.nonceBuf, seq)
		ct = fragment
	} else {
		if len(fragment) < tls12ExplicitNonceLen {
			return 0, nil, false
		}
		copy(c.nonceBuf[0:4], c.iv)
		copy(c.nonceBuf[4:12], fragment[0:tls12ExplicitNonceLen])
		nonce = c.nonceBuf[:]
		ct = fragment[tls12ExplicitNonceLen:]
	}
	ptLen := len(ct) - c.aead.Overhead()
	if ptLen < 0 {
		return 0, nil, false
	}
	aad := c.putAAD(&c.aadBuf, seq, typ, ptLen)
	pt, err := c.aead.Open(ct[:0], nonce, ct, aad)
	if err != nil {
		return 0, nil, false
	}
	c.seq++
	return typ, pt, true
}

func tls12Handshake(typ byte, body []byte) []byte {
	out := make([]byte, 4, 4+len(body))
	out[0] = typ
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	return append(out, body...)
}

type tls12HelloOptions struct {
	alpn                 string
	sessionID            []byte
	extendedMasterSecret bool
	secureRenegotiation  bool
	sessionTicket        bool
	ocspStaple           bool
}

func buildTLS12ServerHello(serverRandom []byte, suite uint16, opts tls12HelloOptions) []byte {
	alpn := opts.alpn
	body := make([]byte, 0, 80)
	body = append(body, 0x03, 0x03)
	body = append(body, serverRandom...)
	body = append(body, byte(len(opts.sessionID)))
	body = append(body, opts.sessionID...)
	body = append(body, byte(suite>>8), byte(suite))
	body = append(body, 0x00)

	ext := make([]byte, 0, 36)
	if opts.secureRenegotiation {
		ext = append(ext, 0xff, 0x01, 0x00, 0x01, 0x00)
	}
	if opts.extendedMasterSecret {
		ext = append(ext, 0x00, 0x17, 0x00, 0x00)
	}
	if opts.sessionTicket {
		ext = append(ext, 0x00, 0x23, 0x00, 0x00)
	}
	if opts.ocspStaple {
		ext = append(ext, byte(tlsExtStatusRequest>>8), byte(tlsExtStatusRequest), 0x00, 0x00)
	}
	ext = append(ext, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)
	if alpn != "" {
		inner := []byte{byte(len(alpn))}
		inner = append(inner, alpn...)
		list := append([]byte{byte(len(inner) >> 8), byte(len(inner))}, inner...)
		ext = append(ext, 0x00, 0x10, byte(len(list)>>8), byte(len(list)))
		ext = append(ext, list...)
	}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return tls12Handshake(0x02, body)
}

func buildTLS12Certificate(chain [][]byte) []byte {
	total := 0
	for _, c := range chain {
		total += 3 + len(c)
	}
	body := make([]byte, 0, 3+total)
	body = append(body, byte(total>>16), byte(total>>8), byte(total))
	for _, c := range chain {
		body = append(body, byte(len(c)>>16), byte(len(c)>>8), byte(len(c)))
		body = append(body, c...)
	}
	return tls12Handshake(0x0b, body)
}

var tls12ServerHelloDoneMsg = [4]byte{0x0e, 0, 0, 0}

func (entry *CertEntry) tls12CertificateMsg() []byte {
	if entry.cachedCert12Msg != nil {
		return entry.cachedCert12Msg
	}
	return buildTLS12Certificate(entry.ChainDER)
}

type tls12State struct {
	suite          *tls12Suite
	curve          tls12Curve
	ecdhePriv      *ecdh.PrivateKey
	x25519         x25519Keypair
	clientRandom   [32]byte
	serverRandom   [32]byte
	master         []byte
	transcript     hash.Hash
	reader         *tls12AEAD
	writer         *tls12AEAD
	gotCCS         bool
	ems            bool
	resumed        bool
	sessionStartMs int64
	serverCCSSent  bool
	issueTicket    bool
	sni            string
	clientAuth     clientAuthPolicy
	expectCert     bool
	expectCV       bool
	cvTranscript   hash.Hash
	pending        []byte
	peerCerts      []*x509.Certificate
	peerChain      [][]byte
}

func tls12KeyTypeOf(signer crypto.Signer) (tls12KeyType, bool) {
	switch signer.(type) {
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
		return keyTypeECDSA, true
	case *rsa.PrivateKey:
		return keyTypeRSA, true
	}
	return 0, false
}

func selectTLS12Curve(groups []uint16) (tls12Curve, bool) {
	hasX, hasP := false, false
	for _, g := range groups {
		switch tls12Curve(g) {
		case curveX25519:
			hasX = true
		case curveP256:
			hasP = true
		}
	}
	if hasX {
		return curveX25519, true
	}
	if hasP || len(groups) == 0 {
		return curveP256, true
	}
	return 0, false
}

func (st *tls12State) generateECDHE(pool *x25519KeyPool) ([]byte, error) {
	if st.curve == curveX25519 {
		kp, err := pool.Get()
		if err != nil {
			return nil, err
		}
		st.x25519 = kp
		return st.x25519.pub[:], nil
	}
	priv, pub, err := tls12GenerateECDHE(st.curve)
	if err != nil {
		return nil, err
	}
	st.ecdhePriv = priv
	return pub, nil
}

func (st *tls12State) ecdheShared(peer []byte) ([]byte, bool) {
	if st.curve != curveX25519 {
		return tls12ECDHEShared(st.curve, st.ecdhePriv, peer)
	}
	shared, ok := st.x25519.sharedSecret(peer)
	st.x25519.zero()
	if !ok {
		return nil, false
	}
	return shared[:], true
}

func (st *tls12State) deriveKeys(peer []byte) bool {
	shared, ok := st.ecdheShared(peer)
	if !ok {
		return false
	}
	if st.ems {
		var sessionHashBuf [64]byte
		st.master = tls12ExtendedMasterSecret(st.suite.newHash, shared, st.transcript.Sum(sessionHashBuf[:0]))
	} else {
		st.master = tls12MasterSecret(st.suite.newHash, shared, st.clientRandom[:], st.serverRandom[:])
	}
	return st.installKeys()
}

func (st *tls12State) newServerRandom() bool {
	sentinelAt := tls12RandomLen - len(tls13DowngradeSentinel)
	if _, err := rand.Read(st.serverRandom[:sentinelAt]); err != nil {
		return false
	}
	copy(st.serverRandom[sentinelAt:], tls13DowngradeSentinel)
	return true
}

func (st *tls12State) installKeys() bool {
	cwk, swk, civ, siv := tls12KeyBlock(st.suite.newHash, st.master, st.clientRandom[:], st.serverRandom[:], st.suite.keyLen, st.suite.ivLen)
	rAead, err := st.suite.aead(cwk)
	if err != nil {
		return false
	}
	wAead, err := st.suite.aead(swk)
	if err != nil {
		return false
	}
	st.reader = &tls12AEAD{aead: rAead, iv: civ, isChaCha: st.suite.isChaCha}
	st.writer = &tls12AEAD{aead: wAead, iv: siv, isChaCha: st.suite.isChaCha}
	return true
}

func buildTLS12AppDataRecords(dst []byte, w *tls12AEAD, payload []byte) []byte {
	return buildTLS12AppDataRecordsParts(dst, w, nil, payload)
}

func buildTLS12AppDataRecordsParts(dst []byte, w *tls12AEAD, head, body []byte) []byte {
	total := len(head) + len(body)
	if w == nil || total == 0 {
		return dst
	}
	prefix := w.recordPrefixLen()
	perRecord := prefix + w.aead.Overhead()
	records := (total + MaxRecordPayload - 1) / MaxRecordPayload
	dst = ensureTailCap(dst, total+records*perRecord)
	for len(head) > 0 {
		hdr := len(dst)
		n := min(len(head), MaxRecordPayload)
		m := min(len(body), MaxRecordPayload-n)
		dst = append(dst[:hdr+prefix], head[:n]...)
		dst = append(dst, body[:m]...)
		head, body = head[n:], body[m:]
		dst = w.sealInPlace(dst, hdr, 0x17)
	}
	for len(body) > 0 {
		chunk := body[:min(len(body), MaxRecordPayload)]
		body = body[len(chunk):]
		dst = w.sealTo(dst, 0x17, chunk)
	}
	return dst
}

func parseTLS12ClientKeyExchange(msg []byte) ([]byte, bool) {
	if len(msg) < 4 || msg[0] != 0x10 {
		return nil, false
	}
	body := msg[4:]
	if len(body) < 1 {
		return nil, false
	}
	pl := int(body[0])
	if 1+pl > len(body) {
		return nil, false
	}
	return body[1 : 1+pl], true
}

const (
	sigSchemeECDSASHA256    uint16 = 0x0403
	sigSchemeRSAPSSSHA256   uint16 = 0x0804
	sigSchemeRSAPKCS1SHA256 uint16 = 0x0401
	sigSchemeEd25519        uint16 = 0x0807
)

// tls12Sign signs a ServerKeyExchange. In TLS 1.2 the ECDSA scheme names only
// the hash, so SHA-256 applies to every curve; RSA prefers PSS and falls back to
// PKCS#1 v1.5 for clients that do not offer PSS.
func tls12Sign(signer crypto.Signer, msg []byte, offered []uint16) (uint16, []byte, error) {
	d := sha256.Sum256(msg)
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		if !schemeOffered(offered, sigSchemeECDSASHA256) {
			return 0, nil, errNoCommonSignatureScheme
		}
		sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
		return sigSchemeECDSASHA256, sig, err
	case ed25519.PrivateKey:
		if !schemeOffered(offered, sigSchemeEd25519) {
			return 0, nil, errNoCommonSignatureScheme
		}
		return sigSchemeEd25519, ed25519.Sign(k, msg), nil
	case *rsa.PrivateKey:
		if schemeOffered(offered, sigSchemeRSAPSSSHA256) {
			sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
			return sigSchemeRSAPSSSHA256, sig, err
		}
		if schemeOffered(offered, sigSchemeRSAPKCS1SHA256) {
			sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
			return sigSchemeRSAPKCS1SHA256, sig, err
		}
		return 0, nil, errNoCommonSignatureScheme
	}
	return 0, nil, errUnsupportedSignatureKey
}

func buildTLS12ServerKeyExchange(signer crypto.Signer, clientRandom, serverRandom []byte, curve tls12Curve, pub []byte, offered []uint16) ([]byte, error) {
	params := make([]byte, 0, 4+len(pub))
	params = append(params, 0x03)
	params = append(params, byte(uint16(curve)>>8), byte(uint16(curve)))
	params = append(params, byte(len(pub)))
	params = append(params, pub...)

	signed := make([]byte, 0, 64+len(params))
	signed = append(signed, clientRandom...)
	signed = append(signed, serverRandom...)
	signed = append(signed, params...)

	scheme, sig, err := tls12Sign(signer, signed, offered)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, len(params)+4+len(sig))
	body = append(body, params...)
	body = append(body, byte(scheme>>8), byte(scheme))
	body = append(body, byte(len(sig)>>8), byte(len(sig)))
	body = append(body, sig...)
	return tls12Handshake(0x0c, body), nil
}
