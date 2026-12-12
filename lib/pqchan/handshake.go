package pqchan

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

// Protocol constants.
const (
	// protoMagic identifies pqchan handshakes on the wire.
	protoMagic = "PQCH"
	// protoVersion is the current handshake version.
	protoVersion uint8 = 1
	// helloContext is the ML-DSA context that binds handshake signatures to
	// this protocol, preventing signature mix-and-match attacks.
	helloContext = "go-post-quantum/pqchan/v1/hello"
	// maxHandshakeBytes bounds the length-delimited handshake messages.
	// ML-DSA-87 identities (2592B keys + 4627B sigs) fit comfortably.
	maxHandshakeBytes = 32 * 1024
)

// Role identifies which side of a pqchan connection an endpoint plays.
type Role uint8

const (
	// RoleClient is the initiator: it posts its hybrid public key first.
	RoleClient Role = iota
	// RoleServer is the responder: it encapsulates and authenticates last.
	RoleServer
)

func (r Role) String() string {
	if r == RoleServer {
		return "server"
	}
	return "client"
}

// HandshakeInfo is a human-readable summary of an established pqchan
// session, surfaced by Conn.Info for logs, CLIs, and demos.
type HandshakeInfo struct {
	// Role this endpoint played ("client" or "server").
	Role string
	// Version is the pqchan protocol version.
	Version uint8
	// KEM is the ML-KEM parameter set name, e.g. "ML-KEM-768".
	KEM string
	// SigAlgo is the ML-DSA parameter set name, e.g. "ML-DSA-65".
	SigAlgo string
	// Exchange describes the key exchange construction.
	Exchange string
	// Cipher describes the record protection.
	Cipher string
	// TranscriptHash is the hex SHA-256 of hello1||hello2 (full wire bytes).
	TranscriptHash string
	// RemoteIdentityFingerprint fingerprints the peer's ML-DSA identity key.
	RemoteIdentityFingerprint string
	// BytesOnWire is the total handshake bytes exchanged.
	BytesOnWire int
	// EstablishedAt is when the handshake completed.
	EstablishedAt time.Time
}

// String renders the handshake info as a multi-line transcript block.
func (h HandshakeInfo) String() string {
	return fmt.Sprintf(
		"pqchan handshake (%s side)\n"+
			"  protocol:        v%d\n"+
			"  key exchange:    %s\n"+
			"  identity:        %s, context %q\n"+
			"  transcript:      SHA-256 %s\n"+
			"  channel keys:    %s (HKDF-SHA256, direction-separated)\n"+
			"  peer identity:   %s\n"+
			"  handshake size:  %d bytes on wire\n"+
			"  established:     %s",
		h.Role, h.Version, h.Exchange, h.SigAlgo, helloContext,
		h.TranscriptHash, h.Cipher, h.RemoteIdentityFingerprint,
		h.BytesOnWire, h.EstablishedAt.Format(time.RFC3339Nano),
	)
}

// --- wire encoding ---
//
// Both handshake messages are length-delimited:
//
//	u32be message length || <payload>
//
// The payload has a fixed layout derived from the declared ML-DSA parameter
// set (no inner length prefixes):
//
//	hello1 payload: magic(4) || version(1) || sigset(1) || nonce(32)
//	               || x25519pub(32) || mlkem768pub(1184)
//	               || identitypub(sigSetPKSize) || signature(sigSetSigSize)
//	hello2 payload: magic(4) || version(1) || sigset(1)
//	               || x25519pub(32) || mlkem768ct(1088)
//	               || identitypub(sigSetPKSize) || signature(sigSetSigSize)
//
// Signatures are computed over the payload with the signature field removed
// (the transcript prefix), and bound to pqchan via the ML-DSA context string.

func encodeMessage(payload []byte) []byte {
	if len(payload) > maxHandshakeBytes {
		panic("pqchan: handshake message too large")
	}
	out := make([]byte, 4+len(payload))
	// #nosec G115 -- maxHandshakeBytes is 32 KiB, below MaxUint32.
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

func buildHello1(nonce [32]byte, sigSet pqsig.Parameters, pk hybrid.PublicKey, idPub []byte, sig []byte) []byte {
	return encodeMessage(append(hello1Body(sigSet, nonce, pk, idPub), sig...))
}

func buildHello2(sigSet pqsig.Parameters, share hybrid.KeyShare, idPub []byte, sig []byte) []byte {
	return encodeMessage(append(helloBody(sigSet, share, idPub), sig...))
}

// hello is a parsed handshake message.
type hello struct {
	payload  []byte // full wire payload (excluding the u32 length prefix)
	body     []byte // payload minus the trailing signature (the signed transcript)
	sigma    []byte // trailing signature bytes
	sigSet   pqsig.Parameters
	identity pqsig.PublicKey
	// hello1-only fields:
	nonce    [32]byte
	hybridPK hybrid.PublicKey // initiator public key (client message)
	// hello2-only fields:
	share    hybrid.KeyShare // responder key share (server message)
	isServer bool
}

func parseHello(payload []byte, expectServer bool) (*hello, error) {
	if len(payload) < 8 || string(payload[:4]) != protoMagic {
		return nil, fmt.Errorf("pqchan: bad magic")
	}
	if payload[4] != protoVersion {
		return nil, fmt.Errorf("pqchan: unsupported protocol version %d", payload[4])
	}
	sigSet, err := paramsFromByte(payload[5])
	if err != nil {
		return nil, err
	}
	pkSize := sigSet.PublicKeySize()
	sigSize := sigSet.SignatureSize()

	// Layout sizes.
	h1Fixed := 4 + 1 + 1 + 32 + 32 + hybrid.MLKEM768PublicSize // through mlkem pub
	h2Fixed := 4 + 1 + 1 + 32 + hybrid.MLKEM768CiphertextSize  // through kem ct
	fixed := h1Fixed
	if expectServer {
		fixed = h2Fixed
	}
	minLen := fixed + pkSize + sigSize
	if len(payload) != minLen {
		return nil, fmt.Errorf("pqchan: %s payload length %d, want %d", roleName(expectServer), len(payload), minLen)
	}

	h := &hello{
		payload:  payload,
		body:     payload[:len(payload)-sigSize],
		sigma:    payload[len(payload)-sigSize:],
		sigSet:   sigSet,
		isServer: expectServer,
	}
	idPub := payload[len(payload)-sigSize-pkSize : len(payload)-sigSize]
	h.identity, err = pqsig.NewPublicKey(sigSet, idPub)
	if err != nil {
		return nil, fmt.Errorf("pqchan: parse %s identity: %w", roleName(expectServer), err)
	}

	// Offsets: magic[0:4) version[4] sigset[5], then per-message fields.
	if expectServer {
		// x25519pub[6:38) ciphertext[38:38+1088)
		copy(h.share.X25519[:], payload[6:38])
		h.share.Ciphertext = make([]byte, hybrid.MLKEM768CiphertextSize)
		copy(h.share.Ciphertext, payload[38:h2Fixed])
	} else {
		// nonce[6:38) x25519pub[38:70) mlkemPub[70:70+1184)
		copy(h.nonce[:], payload[6:38])
		copy(h.hybridPK.X25519[:], payload[38:70])
		h.hybridPK.MLKEM = make([]byte, hybrid.MLKEM768PublicSize)
		copy(h.hybridPK.MLKEM, payload[70:h1Fixed])
	}
	return h, nil
}

func roleName(expectServer bool) string {
	if expectServer {
		return "hello2 (server)"
	}
	return "hello1 (client)"
}

func sigSetByte(p pqsig.Parameters) byte {
	switch p.String() {
	case "ML-DSA-44":
		return 1
	case "ML-DSA-65":
		return 2
	case "ML-DSA-87":
		return 3
	default:
		return 0
	}
}

func paramsFromByte(b byte) (pqsig.Parameters, error) {
	switch b {
	case 1:
		return pqsig.ParseSet("44")
	case 2:
		return pqsig.ParseSet("65")
	case 3:
		return pqsig.ParseSet("87")
	default:
		return pqsig.Parameters{}, fmt.Errorf("pqchan: unknown signature set byte %d", b)
	}
}

// readMessage reads a length-delimited handshake message from r.
func readMessage(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > maxHandshakeBytes {
		return nil, fmt.Errorf("pqchan: handshake message too large (%d bytes)", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// --- key schedule ---

// deriveChannelKeys turns the transcript hash and the 64-byte hybrid shared
// secret (X25519 || ML-KEM) into direction-separated AES-256-GCM AEADs via
// HKDF-SHA256, mirroring the spirit of the TLS 1.3 key schedule.
func deriveChannelKeys(th, secret []byte) (c2s, s2c keyAEAD, err error) {
	prk, err := hkdf.Extract(sha256.New, secret, th)
	if err != nil {
		return nil, nil, fmt.Errorf("pqchan: HKDF extract: %w", err)
	}
	expand := func(info string) (keyAEAD, error) {
		okm, err := hkdf.Expand(sha256.New, prk, info, 32)
		if err != nil {
			return nil, fmt.Errorf("pqchan: HKDF expand: %w", err)
		}
		return newAEAD(okm)
	}
	c2s, err = expand("pqchan v1 client-to-server")
	if err != nil {
		return nil, nil, err
	}
	s2c, err = expand("pqchan v1 server-to-client")
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

// --- handshake drivers ---

// serverHandshake runs the server side of the handshake over conn.
func (o *Options) serverHandshake(ctx context.Context, conn net.Conn) (*Conn, error) {
	if err := o.setDeadline(ctx, conn); err != nil {
		return nil, err
	}

	payload, err := readMessage(conn)
	if err != nil {
		return nil, fmt.Errorf("pqchan: read hello1: %w", err)
	}
	h1, err := parseHello(payload, false)
	if err != nil {
		return nil, err
	}

	// Authenticate the claim before TOFU can persist a new peer identity.
	if err := h1.identity.Verify(h1.body, h1.sigma, helloContext); err != nil {
		return nil, fmt.Errorf("pqchan: client signature invalid: %w", err)
	}
	if err := o.Trust.Verify(h1.identity); err != nil {
		return nil, fmt.Errorf("pqchan: untrusted client identity: %w", err)
	}

	// Hybrid key exchange: ephemeral X25519 + encapsulate to client ML-KEM.
	share, secret, err := hybrid.NewResponder().Handle(h1.hybridPK)
	if err != nil {
		return nil, err
	}

	// Build hello2; sign the transcript hello1||hello2body.
	idPub := o.Identity.Public().Bytes()
	h2body := helloBody(o.Identity.Params, share, idPub)
	sig, err := o.Identity.Sign(append(append([]byte{}, h1.payload...), h2body...), helloContext)
	if err != nil {
		return nil, fmt.Errorf("pqchan: sign hello2: %w", err)
	}
	h2 := buildHello2(o.Identity.Params, share, idPub, sig)
	if _, err := conn.Write(h2); err != nil {
		return nil, fmt.Errorf("pqchan: write hello2: %w", err)
	}

	// Key schedule over the full transcript (including signatures).
	h2payload := h2[4:]
	th := sha256.Sum256(append(append([]byte{}, h1.payload...), h2payload...))
	c2sKey, s2cKey, err := deriveChannelKeys(th[:], secret)
	if err != nil {
		return nil, err
	}
	// A handshake timeout must not limit the lifetime of an established channel.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("pqchan: clear handshake deadline: %w", err)
	}

	info := HandshakeInfo{
		Role:                      RoleServer.String(),
		Version:                   protoVersion,
		KEM:                       "ML-KEM-768",
		SigAlgo:                   o.Identity.Params.String(),
		Exchange:                  "hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)",
		Cipher:                    "AES-256-GCM",
		TranscriptHash:            fmt.Sprintf("%x", th),
		RemoteIdentityFingerprint: h1.identity.Fingerprint(),
		BytesOnWire:               len(h1.payload) + len(h2payload),
		EstablishedAt:             time.Now(),
	}
	// Server direction mapping: sends with the server→client key, receives
	// with the client→server key.
	return newConn(conn, RoleServer, s2cKey, c2sKey, info, h1.identity, o), nil
}

// clientHandshake runs the client side of the handshake over conn.
func (o *Options) clientHandshake(ctx context.Context, conn net.Conn) (*Conn, error) {
	if err := o.setDeadline(ctx, conn); err != nil {
		return nil, err
	}

	// Fresh session key material: ephemeral X25519 + ML-KEM-768 key pair
	// (lib/hybrid mirrors TLS's X25519MLKEM768 construction).
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		return nil, err
	}
	pk := initiator.Public()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("pqchan: read nonce: %w", err)
	}

	idPub := o.Identity.Public().Bytes()
	h1body := hello1Body(o.Identity.Params, nonce, pk, idPub)
	sig, err := o.Identity.Sign(h1body, helloContext)
	if err != nil {
		return nil, fmt.Errorf("pqchan: sign hello1: %w", err)
	}
	h1 := buildHello1(nonce, o.Identity.Params, pk, idPub, sig)
	if _, err := conn.Write(h1); err != nil {
		return nil, fmt.Errorf("pqchan: write hello1: %w", err)
	}

	// Read hello2.
	payload, err := readMessage(conn)
	if err != nil {
		return nil, fmt.Errorf("pqchan: read hello2: %w", err)
	}
	h2, err := parseHello(payload, true)
	if err != nil {
		return nil, err
	}

	// Authenticate the transcript before TOFU can persist the server identity.
	h1payload := h1[4:]
	if err := h2.identity.Verify(append(append([]byte{}, h1payload...), h2.body...), h2.sigma, helloContext); err != nil {
		return nil, fmt.Errorf("pqchan: server signature invalid: %w", err)
	}
	if err := o.Trust.Verify(h2.identity); err != nil {
		return nil, fmt.Errorf("pqchan: untrusted server identity: %w", err)
	}

	// Finish the hybrid exchange: decapsulate + X25519.
	secret, err := initiator.Finish(h2.share)
	if err != nil {
		return nil, err
	}
	h2payload := payload
	th := sha256.Sum256(append(append([]byte{}, h1payload...), h2payload...))
	c2sKey, s2cKey, err := deriveChannelKeys(th[:], secret)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("pqchan: clear handshake deadline: %w", err)
	}

	info := HandshakeInfo{
		Role:                      RoleClient.String(),
		Version:                   protoVersion,
		KEM:                       "ML-KEM-768",
		SigAlgo:                   o.Identity.Params.String(),
		Exchange:                  "hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)",
		Cipher:                    "AES-256-GCM",
		TranscriptHash:            fmt.Sprintf("%x", th),
		RemoteIdentityFingerprint: h2.identity.Fingerprint(),
		BytesOnWire:               len(h1payload) + len(h2payload),
		EstablishedAt:             time.Now(),
	}
	return newConn(conn, RoleClient, c2sKey, s2cKey, info, h2.identity, o), nil
}

// hello1Body builds the signed transcript prefix of hello1 (payload minus
// signature).
func hello1Body(sigSet pqsig.Parameters, nonce [32]byte, pk hybrid.PublicKey, idPub []byte) []byte {
	payload := make([]byte, 0, 128)
	payload = append(payload, protoMagic...)
	payload = append(payload, protoVersion)
	payload = append(payload, sigSetByte(sigSet))
	payload = append(payload, nonce[:]...)
	payload = append(payload, pk.X25519[:]...)
	payload = append(payload, pk.MLKEM...)
	payload = append(payload, idPub...)
	return payload
}

// helloBody builds the signed transcript prefix of hello2.
func helloBody(sigSet pqsig.Parameters, share hybrid.KeyShare, idPub []byte) []byte {
	payload := make([]byte, 0, 128)
	payload = append(payload, protoMagic...)
	payload = append(payload, protoVersion)
	payload = append(payload, sigSetByte(sigSet))
	payload = append(payload, share.X25519[:]...)
	payload = append(payload, share.Ciphertext...)
	payload = append(payload, idPub...)
	return payload
}
