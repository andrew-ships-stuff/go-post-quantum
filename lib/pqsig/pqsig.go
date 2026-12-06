// Package pqsig provides ergonomic helpers around the Go standard library's
// crypto/mldsa package: ML-DSA (formerly Dilithium), the digital signature
// scheme standardized by NIST in FIPS 204.
//
// # Why post-quantum signatures?
//
// Shor's algorithm breaks RSA and ECDSA/EdDSA signatures just as it breaks
// key exchange. ML-DSA is based on structured lattices (module-LWE) and is
// believed secure against quantum computers. It is the signature scheme that
// pairs naturally with ML-KEM: together they cover the two halves of modern
// transport security (key establishment + authentication) with NIST-standardized
// post-quantum algorithms.
//
// # Parameter sets (FIPS 204)
//
//	ML-DSA-44  (level 1, smallest/faster; comparable to RSA-1024-era security)
//	ML-DSA-65  (level 3; the recommended general-purpose default)
//	ML-DSA-87  (level 5; highest security, largest signatures)
//
// Signatures are large compared to Ed25519 (64 bytes): ML-DSA-65 signatures
// are 3309 bytes and public keys 1952 bytes. That is the price of lattice
// signatures today; it matters for bandwidth-sensitive protocols but not for
// the service-to-service patterns in this repository.
//
// # Context-bound signatures
//
// ML-DSA supports an optional context string (see mldsa.Options.Context).
// Binding a signature to a context — for example the protocol name, message
// purpose, or a full transcript — prevents signature-mix-and-match attacks
// across protocols. The helpers in this package take a context argument for
// exactly that reason. Use a non-empty, protocol-specific context whenever
// signatures cross protocol boundaries.
package pqsig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

// Parameters is an alias for mldsa.Parameters (an ML-DSA parameter set such
// as ML-DSA-44/65/87), re-exported so consumers of this package don't need
// to import crypto/mldsa directly for basic usage.
type Parameters = mldsa.Parameters

// DefaultSet is ML-DSA-65, the recommended general-purpose parameter set.
func DefaultSet() mldsa.Parameters { return mldsa.MLDSA65() }

// ParseSet accepts friendly names such as "44", "mldsa44", "ml-dsa-65",
// "ML-DSA-87", or the legacy name "dilithium3" (ML-DSA-65 is the former
// "Dilithium3"; 44↔Dilithium2, 87↔Dilithium5).
func ParseSet(name string) (mldsa.Parameters, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "44", "mldsa44", "ml-dsa-44", "dilithium2":
		return mldsa.MLDSA44(), nil
	case "65", "mldsa65", "ml-dsa-65", "dilithium3":
		return mldsa.MLDSA65(), nil
	case "87", "mldsa87", "ml-dsa-87", "dilithium5":
		return mldsa.MLDSA87(), nil
	case "":
		return mldsa.MLDSA65(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("pqsig: unknown ML-DSA set %q (want 44, 65, or 87)", name)
	}
}

// PublicKey is an ML-DSA verification key.
type PublicKey struct {
	Params mldsa.Parameters
	pk     *mldsa.PublicKey
}

// NewPublicKey parses an encoded ML-DSA public key for the given parameter
// set.
func NewPublicKey(set mldsa.Parameters, encoded []byte) (PublicKey, error) {
	pk, err := mldsa.NewPublicKey(set, encoded)
	if err != nil {
		return PublicKey{}, fmt.Errorf("pqsig: parse ML-DSA public key: %w", err)
	}
	return PublicKey{Params: set, pk: pk}, nil
}

// Bytes returns the encoded public key.
func (pk PublicKey) Bytes() []byte {
	if pk.pk == nil {
		return nil
	}
	return pk.pk.Bytes()
}

// MarshalPEM serializes the public key to PEM.
func (pk PublicKey) MarshalPEM() ([]byte, error) {
	if pk.pk == nil {
		return nil, fmt.Errorf("pqsig: nil public key")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePublic(pk.Params),
		Bytes: pk.Bytes(),
	}), nil
}

// Fingerprint returns a short "sha256:aa:bb:..." fingerprint of the public
// key, suitable for logs and trust displays.
func (pk PublicKey) Fingerprint() string {
	return fingerprint(pk.Bytes())
}

// Verify checks sig against message under this public key, using the given
// signing context (must match the context used at signing time; pass "" for
// no context).
func (pk PublicKey) Verify(message, sig []byte, context string) error {
	if pk.pk == nil {
		return fmt.Errorf("pqsig: nil public key")
	}
	return mldsa.Verify(pk.pk, message, sig, &mldsa.Options{Context: context})
}

// KeyPair is a full ML-DSA signing key pair. The private key is stored as its
// 32-byte seed (the canonical serialization form; see mldsa.NewPrivateKey).
type KeyPair struct {
	Params mldsa.Parameters
	sk     *mldsa.PrivateKey
	pub    PublicKey
	seed   []byte
}

// Generate creates a fresh ML-DSA key pair for the given parameter set.
func Generate(set mldsa.Parameters) (*KeyPair, error) {
	sk, err := mldsa.GenerateKey(set)
	if err != nil {
		return nil, fmt.Errorf("pqsig: generate ML-DSA key: %w", err)
	}
	return newKeyPair(set, sk.Bytes(), sk)
}

// NewKeyPairFromSeed reconstructs a key pair from a 32-byte private seed.
func NewKeyPairFromSeed(set mldsa.Parameters, seed []byte) (*KeyPair, error) {
	sk, err := mldsa.NewPrivateKey(set, seed)
	if err != nil {
		return nil, fmt.Errorf("pqsig: parse ML-DSA seed: %w", err)
	}
	return newKeyPair(set, seed, sk)
}

func newKeyPair(set mldsa.Parameters, seed []byte, sk *mldsa.PrivateKey) (*KeyPair, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("pqsig: seed must be %d bytes, got %d", mldsa.PrivateKeySize, len(seed))
	}
	seedCopy := make([]byte, len(seed))
	copy(seedCopy, seed)
	return &KeyPair{
		Params: set,
		sk:     sk,
		pub:    PublicKey{Params: set, pk: sk.PublicKey()},
		seed:   seedCopy,
	}, nil
}

// Seed returns a copy of the private key seed. Keep it secret!
func (kp *KeyPair) Seed() []byte {
	out := make([]byte, len(kp.seed))
	copy(out, kp.seed)
	return out
}

// Public returns the verification key, safe to share.
func (kp *KeyPair) Public() PublicKey { return kp.pub }

// Signer exposes the underlying crypto.Signer (e.g. for x509 or JWT libs).
func (kp *KeyPair) Signer() crypto.Signer { return kp.sk }

// Sign signs message with the ML-DSA context bound into the signature.
// Use a distinct, protocol-specific context string to prevent
// signature-mix-and-match across protocols.
func (kp *KeyPair) Sign(message []byte, context string) ([]byte, error) {
	if kp.sk == nil {
		return nil, fmt.Errorf("pqsig: nil private key")
	}
	return kp.sk.SignDeterministic(message, &mldsa.Options{Context: context})
}

// PEM type names used for serialization.
func pemTypePrivate(set mldsa.Parameters) string { return set.String() + " Private Key" }
func pemTypePublic(set mldsa.Parameters) string  { return set.String() + " Public Key" }

// MarshalPrivatePEM serializes the private key seed to PEM.
func (kp *KeyPair) MarshalPrivatePEM() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePrivate(kp.Params),
		Bytes: kp.seed,
	}), nil
}

// MarshalPublicPEM serializes the public key to PEM.
func (kp *KeyPair) MarshalPublicPEM() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePublic(kp.Params),
		Bytes: kp.pub.Bytes(),
	}), nil
}

// LoadPrivatePEM parses a private key PEM file.
func LoadPrivatePEM(data []byte) (*KeyPair, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("pqsig: no PEM block found")
	}
	set, err := setFromPEMType(block.Type)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(block.Type, "Private Key") {
		return nil, fmt.Errorf("pqsig: expected a private key PEM, got %q", block.Type)
	}
	return NewKeyPairFromSeed(set, block.Bytes)
}

// LoadPublicPEM parses a public key PEM file.
func LoadPublicPEM(data []byte) (PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return PublicKey{}, fmt.Errorf("pqsig: no PEM block found")
	}
	set, err := setFromPEMType(block.Type)
	if err != nil {
		return PublicKey{}, err
	}
	if !strings.HasSuffix(block.Type, "Public Key") {
		return PublicKey{}, fmt.Errorf("pqsig: expected a public key PEM, got %q", block.Type)
	}
	pk, err := mldsa.NewPublicKey(set, block.Bytes)
	if err != nil {
		return PublicKey{}, fmt.Errorf("pqsig: parse ML-DSA public key: %w", err)
	}
	return PublicKey{Params: set, pk: pk}, nil
}

func setFromPEMType(t string) (mldsa.Parameters, error) {
	switch {
	case strings.Contains(t, "44"):
		return mldsa.MLDSA44(), nil
	case strings.Contains(t, "65"):
		return mldsa.MLDSA65(), nil
	case strings.Contains(t, "87"):
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("pqsig: cannot determine ML-DSA set from PEM type %q", t)
	}
}

// fingerprint returns the "sha256:aa:bb:cc:..." style fingerprint of data.
func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	parts := make([]string, 0, len(hexSum)/2)
	for i := 0; i < len(hexSum); i += 2 {
		parts = append(parts, hexSum[i:i+2])
	}
	return "sha256:" + strings.Join(parts, ":")
}

// Fingerprint is the exported fingerprint helper (same format as
// tlsq.FingerprintSHA256) for arbitrary data.
func Fingerprint(data []byte) string { return fingerprint(data) }

// RandomNonce returns n random bytes from the crypto-random source.
func RandomNonce(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("pqsig: read random: %w", err)
	}
	return b, nil
}
