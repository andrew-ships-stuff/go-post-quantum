// Package mlkemx provides ergonomic helpers around the Go standard library's
// crypto/mlkem package: ML-KEM (formerly Kyber), the key encapsulation
// mechanism standardized by NIST in FIPS 203.
//
// ML-KEM is the post-quantum workhorse of modern TLS: the X25519MLKEM768
// hybrid group (negotiated automatically by Go 1.24+) is built from ML-KEM-768
// plus classical X25519. It is also usable standalone, for example in
// application-level key establishment between services (see lib/pqchan).
//
// # How a KEM differs from ordinary public-key encryption
//
// A key encapsulation mechanism (KEM) works in three steps:
//
//  1. KeyGen: the receiver generates a key pair (encapsulation key = public,
//     decapsulation key = secret) and publishes the encapsulation key.
//  2. Encaps: the sender encapsulates to the public key, producing a
//     ciphertext and a shared secret. Only the ciphertext travels.
//  3. Decaps: the receiver decapsulates the ciphertext with the secret key,
//     recovering the same shared secret.
//
// The shared secret is then fed into a KDF (HKDF) to derive symmetric keys.
//
// # Parameter sets
//
// This package exposes the two sets implemented by the Go standard library:
//
//	ML-KEM-768  (NIST security level 3) — the recommended default
//	ML-KEM-1024 (NIST security level 5) — highest standardization level
package mlkemx

import (
	"crypto"
	"crypto/mlkem"
	"encoding/pem"
	"fmt"
	"strings"
)

// Set identifies an ML-KEM parameter set.
type Set int

const (
	// Set768 is ML-KEM-768, NIST level 3. Recommended default: it matches
	// the ML-KEM-768 used inside TLS's X25519MLKEM768 hybrid group.
	Set768 Set = iota + 1
	// Set1024 is ML-KEM-1024, NIST level 5.
	Set1024
)

// DefaultSet is the parameter set used when nothing else is specified.
const DefaultSet = Set768

// String returns the FIPS 203 name of the set, e.g. "ML-KEM-768".
func (s Set) String() string {
	switch s {
	case Set768:
		return "ML-KEM-768"
	case Set1024:
		return "ML-KEM-1024"
	default:
		return fmt.Sprintf("ML-KEM-?(%d)", int(s))
	}
}

// ParseSet accepts friendly names such as "768", "ml-kem-768",
// "ML-KEM-1024", or the legacy draft name "kyber768" (mapped, with the
// understanding that Kyber was renamed ML-KEM when standardized).
func ParseSet(name string) (Set, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "768", "ml-kem-768", "mlkem768", "mlkem-768", "kyber768", "kyber-768":
		return Set768, nil
	case "1024", "ml-kem-1024", "mlkem1024", "mlkem-1024", "kyber1024", "kyber-1024":
		return Set1024, nil
	default:
		return 0, fmt.Errorf("mlkemx: unknown ML-KEM set %q (want 768 or 1024)", name)
	}
}

// Sizes of the parameter sets, per FIPS 203.
func (s Set) publicSize() int {
	switch s {
	case Set768:
		return mlkem.EncapsulationKeySize768 // 1184
	case Set1024:
		return mlkem.EncapsulationKeySize1024 // 1568
	default:
		return 0
	}
}

// PublicSize returns the size in bytes of an encapsulation (public) key.
func (s Set) PublicSize() int { return s.publicSize() }

// CiphertextSize returns the size in bytes of a ciphertext.
func (s Set) CiphertextSize() int {
	switch s {
	case Set768:
		return mlkem.CiphertextSize768 // 1088
	case Set1024:
		return mlkem.CiphertextSize1024 // 1568
	default:
		return 0
	}
}

// SecretSize returns the size in bytes of the secret key seed ("d || z" form).
func (s Set) SecretSize() int { return mlkem.SeedSize } // 64

// SharedKeySize returns the size in bytes of a shared secret.
func (s Set) SharedKeySize() int { return mlkem.SharedKeySize } // 32

// PublicKey is an ML-KEM encapsulation key (the public half of a KEM key
// pair). The party that wants to establish a shared secret with the key owner
// encapsulates to this key.
type PublicKey struct {
	Set Set
	enc crypto.Encapsulator
}

// Bytes returns the encoded encapsulation key.
func (pk PublicKey) Bytes() []byte {
	if pk.enc == nil {
		return nil
	}
	return pk.enc.Bytes()
}

// Encapsulate produces a fresh shared key and the ciphertext that the key
// owner needs to recover it. Mirror of the TLS 1.3 hybrid flow: in
// X25519MLKEM768 the *server* encapsulates to the client's posted ML-KEM
// public key and returns the ciphertext in its key share.
func (pk PublicKey) Encapsulate() (sharedKey, ciphertext []byte) {
	if pk.enc == nil {
		return nil, nil
	}
	return pk.enc.Encapsulate()
}

// KeyPair is a full ML-KEM key pair: the secret decapsulation key (stored as
// its 64-byte "d || z" seed) plus the public encapsulation key.
type KeyPair struct {
	Set   Set
	seed  []byte
	decap crypto.Decapsulator
	pub   PublicKey
}

// Generate creates a fresh key pair for the given parameter set using a
// cryptographically secure random source.
func Generate(set Set) (*KeyPair, error) {
	var decap crypto.Decapsulator
	switch set {
	case Set768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("mlkemx: generate ML-KEM-768: %w", err)
		}
		decap = dk
	case Set1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, fmt.Errorf("mlkemx: generate ML-KEM-1024: %w", err)
		}
		decap = dk
	default:
		return nil, fmt.Errorf("mlkemx: invalid set %d", int(set))
	}
	seed, err := secretBytes(decap)
	if err != nil {
		return nil, err
	}
	return newKeyPair(set, seed, decap)
}

// secretBytes extracts the 64-byte "d || z" secret seed from a
// Decapsulator. Both crypto/mlkem decapsulation key types expose Bytes()
// returning exactly this seed form.
func secretBytes(decap crypto.Decapsulator) ([]byte, error) {
	type byter interface{ Bytes() []byte }
	b, ok := decap.(byter)
	if !ok {
		return nil, fmt.Errorf("mlkemx: decapsulation key does not expose Bytes()")
	}
	seed := b.Bytes()
	out := make([]byte, len(seed))
	copy(out, seed)
	return out, nil
}

// NewKeyPair reconstructs a key pair from a secret seed (the 64-byte
// "d || z" form returned by KeyPair.Seed / private-key PEM files).
func NewKeyPair(set Set, seed []byte) (*KeyPair, error) {
	var decap crypto.Decapsulator
	switch set {
	case Set768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, fmt.Errorf("mlkemx: parse ML-KEM-768 seed: %w", err)
		}
		decap = dk
	case Set1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, fmt.Errorf("mlkemx: parse ML-KEM-1024 seed: %w", err)
		}
		decap = dk
	default:
		return nil, fmt.Errorf("mlkemx: invalid set %d", int(set))
	}
	return newKeyPair(set, seed, decap)
}

func newKeyPair(set Set, seed []byte, decap crypto.Decapsulator) (*KeyPair, error) {
	ek := decap.Encapsulator()
	if len(seed) != set.SecretSize() {
		return nil, fmt.Errorf("mlkemx: seed must be %d bytes, got %d", set.SecretSize(), len(seed))
	}
	seedCopy := make([]byte, len(seed))
	copy(seedCopy, seed)
	return &KeyPair{
		Set:   set,
		seed:  seedCopy,
		decap: decap,
		pub: PublicKey{
			Set: set,
			enc: ek,
		},
	}, nil
}

// Seed returns the secret key seed. Keep it secret!
func (kp *KeyPair) Seed() []byte {
	out := make([]byte, len(kp.seed))
	copy(out, kp.seed)
	return out
}

// Public returns the public encapsulation key, safe to share.
func (kp *KeyPair) Public() PublicKey { return kp.pub }

// Decapsulate recovers the shared key from a ciphertext produced by
// Encapsulate against the matching public key.
//
// Note (per FIPS 203): a ciphertext of the correct length but otherwise
// invalid does not error; it yields a "wrong" shared key (implicit
// rejection), so always verify derived keys by use (e.g. via authenticated
// encryption) rather than assuming decapsulation success means validity.
func (kp *KeyPair) Decapsulate(ciphertext []byte) ([]byte, error) {
	if kp.decap == nil {
		return nil, fmt.Errorf("mlkemx: nil decapsulation key")
	}
	return kp.decap.Decapsulate(ciphertext)
}

// Encapsulate is a convenience shorthand for kp.Public().Encapsulate().
func (kp *KeyPair) Encapsulate() (sharedKey, ciphertext []byte) {
	return kp.pub.Encapsulate()
}

// PEM type names used for serialization.
func pemTypePrivate(s Set) string { return s.String() + " Private Key" }
func pemTypePublic(s Set) string  { return s.String() + " Public Key" }

// MarshalPrivatePEM serializes the secret key seed to PEM.
func (kp *KeyPair) MarshalPrivatePEM() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePrivate(kp.Set),
		Bytes: kp.seed,
	}), nil
}

// MarshalPublicPEM serializes the public encapsulation key to PEM.
func (kp *KeyPair) MarshalPublicPEM() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePublic(kp.Set),
		Bytes: kp.pub.Bytes(),
	}), nil
}

// LoadPrivatePEM parses a private key PEM file and returns a KeyPair.
func LoadPrivatePEM(data []byte) (*KeyPair, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("mlkemx: no PEM block found")
	}
	set, err := setFromPEMType(block.Type)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(block.Type, "Private Key") {
		return nil, fmt.Errorf("mlkemx: expected a private key PEM, got %q", block.Type)
	}
	return NewKeyPair(set, block.Bytes)
}

// LoadPublicPEM parses a public key PEM file and returns a PublicKey.
func LoadPublicPEM(data []byte) (PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return PublicKey{}, fmt.Errorf("mlkemx: no PEM block found")
	}
	set, err := setFromPEMType(block.Type)
	if err != nil {
		return PublicKey{}, err
	}
	if !strings.HasSuffix(block.Type, "Public Key") {
		return PublicKey{}, fmt.Errorf("mlkemx: expected a public key PEM, got %q", block.Type)
	}
	switch set {
	case Set768:
		ek, err := mlkem.NewEncapsulationKey768(block.Bytes)
		if err != nil {
			return PublicKey{}, fmt.Errorf("mlkemx: parse ML-KEM-768 public key: %w", err)
		}
		return PublicKey{Set: set, enc: ek}, nil
	case Set1024:
		ek, err := mlkem.NewEncapsulationKey1024(block.Bytes)
		if err != nil {
			return PublicKey{}, fmt.Errorf("mlkemx: parse ML-KEM-1024 public key: %w", err)
		}
		return PublicKey{Set: set, enc: ek}, nil
	default:
		return PublicKey{}, fmt.Errorf("mlkemx: invalid set %d", int(set))
	}
}

func setFromPEMType(t string) (Set, error) {
	switch {
	case strings.Contains(t, "768"):
		return Set768, nil
	case strings.Contains(t, "1024"):
		return Set1024, nil
	default:
		return 0, fmt.Errorf("mlkemx: cannot determine ML-KEM set from PEM type %q", t)
	}
}
