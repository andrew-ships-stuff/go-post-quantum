// Package hybrid demonstrates a key exchange inspired by TLS 1.3's
// X25519MLKEM768 group: a *hybrid* key exchange combining
// classical X25519 elliptic-curve Diffie-Hellman with the post-quantum
// ML-KEM-768 key encapsulation mechanism (FIPS 203).
//
// # Why hybrid?
//
// A properly designed hybrid protocol can preserve secrecy while either
// component remains secure. The surrounding protocol must still bind peers,
// transcripts, and application data; this exchange alone is unauthenticated.
// Use crypto/tls for production TLS and lib/hpke for standardized encryption.
//
// # This package's key exchange
//
//   - The client generates an ML-KEM-768 key pair and an X25519 key pair, and
//     posts both public keys to the responder.
//   - The server generates an ephemeral X25519 key pair, *encapsulates* a
//     shared secret to the client's ML-KEM public key, and returns its X25519
//     public key plus the ML-KEM ciphertext in its own key share.
//   - The client decapsulates the ciphertext to recover the ML-KEM shared
//     secret; both sides compute the X25519 shared secret.
//   - The two secrets are concatenated (X25519 secret || ML-KEM secret).
//
// This is not the RFC 10024 TLS wire format: X25519MLKEM768 puts the ML-KEM
// component first in both key shares and the shared secret. This package
// puts X25519 first for its serialized values and 64-byte secret. Use
// crypto/tls for interoperable TLS; do not send these bytes as TLS key shares.
package hybrid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// Sizes of the hybrid construction (X25519MLKEM768).
const (
	// X25519PublicSize is the size of an X25519 public key.
	X25519PublicSize = 32
	// MLKEM768PublicSize is the size of an ML-KEM-768 encapsulation key.
	MLKEM768PublicSize = mlkem.EncapsulationKeySize768 // 1184
	// MLKEM768CiphertextSize is the size of an ML-KEM-768 ciphertext.
	MLKEM768CiphertextSize = mlkem.CiphertextSize768 // 1088
	// SecretSize is the size of the combined hybrid shared secret
	// (32 bytes X25519 + 32 bytes ML-KEM).
	SecretSize = 64
	// KeyShareSize is the wire size of a responder key share:
	// ephemeral X25519 public key (32) + ML-KEM ciphertext (1088).
	KeyShareSize = X25519PublicSize + MLKEM768CiphertextSize // 1120
)

var x25519Curve = ecdh.X25519()

// PublicKey is an initiator's hybrid public key: an X25519 public key plus an
// ML-KEM-768 encapsulation key. In TLS this is what the client posts in its
// KeyShare extension.
type PublicKey struct {
	X25519 [X25519PublicSize]byte
	MLKEM  []byte // MLKEM768PublicSize bytes
}

// Bytes serializes the public key (X25519 || ML-KEM), for logging or transport.
func (pk PublicKey) Bytes() []byte {
	out := make([]byte, 0, X25519PublicSize+len(pk.MLKEM))
	out = append(out, pk.X25519[:]...)
	return append(out, pk.MLKEM...)
}

// KeyShare is the responder's half of the exchange: an ephemeral X25519
// public key plus the ML-KEM ciphertext that carries the post-quantum
// shared secret. In TLS this is what the server posts in its KeyShare.
type KeyShare struct {
	X25519     [X25519PublicSize]byte
	Ciphertext []byte // MLKEM768CiphertextSize bytes
}

// Bytes serializes the key share (X25519 || ciphertext).
func (ks KeyShare) Bytes() []byte {
	out := make([]byte, 0, KeyShareSize)
	out = append(out, ks.X25519[:]...)
	return append(out, ks.Ciphertext...)
}

// ParseKeyShare deserializes a responder key share.
func ParseKeyShare(b []byte) (KeyShare, error) {
	if len(b) != KeyShareSize {
		return KeyShare{}, fmt.Errorf("hybrid: key share must be %d bytes, got %d", KeyShareSize, len(b))
	}
	var ks KeyShare
	copy(ks.X25519[:], b[:X25519PublicSize])
	ks.Ciphertext = make([]byte, MLKEM768CiphertextSize)
	copy(ks.Ciphertext, b[X25519PublicSize:])
	return ks, nil
}

// Initiator is the party that starts the exchange (the TLS client role). It
// owns an ML-KEM-768 decapsulation key and an X25519 key pair for this
// session, and publishes a PublicKey.
type Initiator struct {
	xPriv *ecdh.PrivateKey
	dk    *mlkem.DecapsulationKey768
}

// NewInitiator generates fresh X25519 and ML-KEM-768 key material.
func NewInitiator() (*Initiator, error) {
	xPriv, err := x25519Curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("hybrid: generate X25519 key: %w", err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("hybrid: generate ML-KEM-768: %w", err)
	}
	return &Initiator{xPriv: xPriv, dk: dk}, nil
}

// Public returns the initiator's public key to post to the responder.
func (i *Initiator) Public() PublicKey {
	return PublicKey{
		X25519: toPublicBytes(i.xPriv.PublicKey().Bytes()),
		MLKEM:  i.dk.EncapsulationKey().Bytes(),
	}
}

// Finish completes the exchange once the responder's KeyShare is received.
// It decapsulates the ML-KEM ciphertext and computes the X25519 shared
// secret, returning the combined 64-byte hybrid secret
// (X25519Secret || MLKEMSharedSecret), in this package's custom order.
func (i *Initiator) Finish(share KeyShare) ([]byte, error) {
	ssK, err := i.dk.Decapsulate(share.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("hybrid: decapsulate ML-KEM: %w", err)
	}
	var responderX [X25519PublicSize]byte
	copy(responderX[:], share.X25519[:])
	responderPub, err := x25519Curve.NewPublicKey(responderX[:])
	if err != nil {
		return nil, fmt.Errorf("hybrid: parse responder X25519 key: %w", err)
	}
	ssX, err := i.xPriv.ECDH(responderPub)
	if err != nil {
		return nil, fmt.Errorf("hybrid: X25519: %w", err)
	}
	secret := make([]byte, 0, SecretSize)
	secret = append(secret, ssX...)
	return append(secret, ssK...), nil
}

// Responder handles an initiator's PublicKey and produces a KeyShare plus the
// shared secret (the TLS server role). A fresh ephemeral X25519 key pair is
// generated per session — this is what gives the hybrid exchange its forward
// secrecy on the classical side.
type Responder struct{}

// NewResponder returns a responder. Responders are stateless; all session
// state lives in the returned KeyShare and secret.
func NewResponder() *Responder { return &Responder{} }

// Handle processes the initiator's public key: it encapsulates a shared
// secret to the initiator's ML-KEM key and pairs it with a fresh ephemeral
// X25519 key pair. Returns the KeyShare to send back and the 64-byte hybrid
// secret (X25519Secret || MLKEMSharedSecret).
func (r *Responder) Handle(pk PublicKey) (KeyShare, []byte, error) {
	ephPriv, err := x25519Curve.GenerateKey(rand.Reader)
	if err != nil {
		return KeyShare{}, nil, fmt.Errorf("hybrid: generate ephemeral X25519: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(pk.MLKEM)
	if err != nil {
		return KeyShare{}, nil, fmt.Errorf("hybrid: parse initiator ML-KEM key: %w", err)
	}
	ssK, ct := ek.Encapsulate()

	var initiatorX [X25519PublicSize]byte
	copy(initiatorX[:], pk.X25519[:])
	initiatorPub, err := x25519Curve.NewPublicKey(initiatorX[:])
	if err != nil {
		return KeyShare{}, nil, fmt.Errorf("hybrid: parse initiator X25519 key: %w", err)
	}
	ssX, err := ephPriv.ECDH(initiatorPub)
	if err != nil {
		return KeyShare{}, nil, fmt.Errorf("hybrid: X25519: %w", err)
	}

	var ks KeyShare
	copy(ks.X25519[:], ephPriv.PublicKey().Bytes())
	ks.Ciphertext = make([]byte, len(ct))
	copy(ks.Ciphertext, ct)

	secret := make([]byte, 0, SecretSize)
	secret = append(secret, ssX...)
	secret = append(secret, ssK...)
	return ks, secret, nil
}

// DeriveChannelKeys expands a 64-byte hybrid secret into independent
// AES-256-GCM channel keys using HKDF-SHA256 (RFC 5869). TLS does not need
// this step (its key schedule handles expansion), but application-level
// protocols built on a hybrid secret should use it:
//
//	c2s, s2c, err := hybrid.DeriveChannelKeys(secret, "my-protocol/v1")
func DeriveChannelKeys(secret []byte, context string) (c2s, s2c cipher.AEAD, err error) {
	if len(secret) != SecretSize {
		return nil, nil, fmt.Errorf("hybrid: secret must be %d bytes, got %d", SecretSize, len(secret))
	}
	prk, err := hkdf.Extract(sha256.New, secret, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("hybrid: HKDF extract: %w", err)
	}
	expand := func(info string) (cipher.AEAD, error) {
		okm, err := hkdf.Expand(sha256.New, prk, info, 32)
		if err != nil {
			return nil, fmt.Errorf("hybrid: HKDF expand (%s): %w", info, err)
		}
		block, err := aes.NewCipher(okm)
		if err != nil {
			return nil, fmt.Errorf("hybrid: new AES: %w", err)
		}
		a, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("hybrid: new GCM: %w", err)
		}
		return a, nil
	}
	c2s, err = expand(context + "/client-to-server")
	if err != nil {
		return nil, nil, err
	}
	s2c, err = expand(context + "/server-to-client")
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

func toPublicBytes(b []byte) [X25519PublicSize]byte {
	var out [X25519PublicSize]byte
	copy(out[:], b)
	return out
}
