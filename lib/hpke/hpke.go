// Package hpke provides ergonomic helpers around the Go standard library's
// crypto/hpke package: Hybrid Public Key Encryption (HPKE), standardized as
// RFC 9180, including the post-quantum hybrid KEMs specified in
// draft-ietf-hpke-pq — most notably X-Wing (MLKEM768-X25519), which combines
// ML-KEM-768 with X25519 using an HPKE KEM construction distinct from TLS
// 1.3's X25519MLKEM768 group.
//
// # What HPKE adds over a raw KEM
//
// A KEM (see lib/mlkemx) produces a shared secret; protecting traffic with
// it then means designing a key schedule, nonce management, and record
// framing yourself — which is exactly what lib/pqchan does for its channel.
// HPKE standardizes the whole pipeline instead: KEM encapsulation, HKDF or
// SHAKE key derivation, sequence-numbered AEAD nonces, optional additional
// authenticated data (AAD), and an exporter mode for deriving further
// secrets. Independent implementations interoperate byte-for-byte; the
// vendored RFC 9180 and draft-ietf-hpke-pq test vectors in testdata/ verify
// this package's wiring against the standard (see testdata/PROVENANCE.md).
//
// # Choosing a suite
//
// The Default suite is X-Wing, the MLKEM768-X25519 hybrid: secure if either
// component is, matching this repository's hybrid-first posture (see
// lib/hybrid). Pure ML-KEM suites (MLKEM768, MLKEM1024) drop the classical
// component; the X25519 suite is a classical baseline for benchmarking and
// interop, not post-quantum. Note that the PQ KEM identifiers come from
// draft-ietf-hpke-pq (a draft, not a final RFC); NIST IR 8547 (October 2026)
// allows a hybrid with at least one approved KEM input to be FIPS 140-
// validated, which is one more reason to prefer the hybrid default.
//
// # Scope
//
// RFC 9180 base mode only: no PSK or authenticated modes. Seal/Open accept
// and return the encapsulated key concatenated with the AEAD ciphertext (the
// one-shot wire form); NewSender/NewRecipient separate them for stateful
// sessions. The info parameter binds protocol context — pass the same value
// on both sides, the way pqsig binds signing contexts. Base mode does not
// authenticate the sender; applications that need sender identity must bind
// HPKE to an authenticated protocol.
package hpke

import (
	stdhpke "crypto/hpke"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Registered cipher-suite component identifiers. KEM IDs 0x0010–0x0020 are
// from RFC 9180 §8.1; the ML-KEM and hybrid IDs are from draft-ietf-hpke-pq.
const (
	KEMP256          uint16 = 0x0010
	KEMP384          uint16 = 0x0011
	KEMP521          uint16 = 0x0012
	KEMX25519        uint16 = 0x0020
	KEMMLKEM768      uint16 = 0x0041
	KEMMLKEM1024     uint16 = 0x0042
	KEMMLKEM768P256  uint16 = 0x0050
	KEMMLKEM1024P384 uint16 = 0x0051
	KEMXWing         uint16 = 0x647a // MLKEM768-X25519, a.k.a. X-Wing
)

// KDF identifiers (RFC 9180 §8.1 registry).
const (
	KDFHKDFSHA256 uint16 = 0x0001
	KDFHKDFSHA384 uint16 = 0x0002
	KDFHKDFSHA512 uint16 = 0x0003
	KDFSHAKE128   uint16 = 0x0010
	KDFSHAKE256   uint16 = 0x0011
)

// AEAD identifiers (RFC 9180 §8.1 registry).
const (
	AEADAES128GCM        uint16 = 0x0001
	AEADAES256GCM        uint16 = 0x0002
	AEADChaCha20Poly1305 uint16 = 0x0003
	AEADExportOnly       uint16 = 0xFFFF
)

// Suite identifies an HPKE cipher suite: a KEM, a KDF, and an AEAD, by their
// registered numeric identifiers. Use the presets below, ParseSuite, or
// construct a Suite directly for combinations the presets do not cover —
// every identifier must resolve in the running toolchain.
type Suite struct {
	// Name is a friendly identifier for logs and CLI output (e.g. "xwing").
	Name string
	// KemID selects the key encapsulation mechanism.
	KemID uint16
	// KDFID selects the key derivation function.
	KDFID uint16
	// AEADID selects the authenticated encryption scheme.
	AEADID uint16
}

// Preset suites. All use HKDF-SHA256 and AES-256-GCM, the AEAD this
// repository uses everywhere else (lib/pqchan, lib/hybrid).
var (
	// Default is the recommended suite: X-Wing (MLKEM768-X25519), the
	// hybrid KEM from draft-ietf-hpke-pq.
	Default = Suite{Name: "xwing", KemID: KEMXWing, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	// MLKEM768 is pure post-quantum ML-KEM-768 (FIPS 203, level 3).
	MLKEM768 = Suite{Name: "mlkem768", KemID: KEMMLKEM768, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	// MLKEM1024 is pure post-quantum ML-KEM-1024 (FIPS 203, level 5).
	MLKEM1024 = Suite{Name: "mlkem1024", KemID: KEMMLKEM1024, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	// MLKEM768P256 pairs ML-KEM-768 with elliptic-curve P-256.
	MLKEM768P256 = Suite{Name: "mlkem768-p256", KemID: KEMMLKEM768P256, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	// MLKEM1024P384 pairs ML-KEM-1024 with elliptic-curve P-384.
	MLKEM1024P384 = Suite{Name: "mlkem1024-p384", KemID: KEMMLKEM1024P384, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	// X25519 is the classical baseline — NOT post-quantum. It exists for
	// benchmarking and for peers that only speak classical HPKE.
	X25519 = Suite{Name: "x25519", KemID: KEMX25519, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
)

// Suites returns the preset suites, recommended first.
func Suites() []Suite {
	return []Suite{Default, MLKEM768, MLKEM1024, MLKEM768P256, MLKEM1024P384, X25519}
}

// ParseSuite maps friendly names (case-insensitive) to preset suites,
// following the conventions of mlkemx.ParseSet and pqsig.ParseSet. The empty
// name selects Default.
func ParseSuite(name string) (Suite, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "default":
		return Default, nil
	case "xwing", "x-wing", "mlkem768-x25519":
		return Default, nil
	case "mlkem768", "ml-kem-768", "mlkem-768", "768", "kyber768":
		return MLKEM768, nil
	case "mlkem1024", "ml-kem-1024", "mlkem-1024", "1024", "kyber1024":
		return MLKEM1024, nil
	case "mlkem768-p256", "mlkem768p256":
		return MLKEM768P256, nil
	case "mlkem1024-p384", "mlkem1024p384":
		return MLKEM1024P384, nil
	case "x25519", "classical":
		return X25519, nil
	default:
		return Suite{}, fmt.Errorf("hpke: unknown suite %q (want xwing, mlkem768, mlkem1024, mlkem768-p256, mlkem1024-p384, or x25519)", name)
	}
}

// PostQuantum reports whether the suite's KEM includes a post-quantum
// component — pure ML-KEM or an ML-KEM hybrid. The X25519 baseline and the
// DHKEM curves are classical.
func (s Suite) PostQuantum() bool {
	switch s.KemID {
	case KEMMLKEM768, KEMMLKEM1024, KEMMLKEM768P256, KEMMLKEM1024P384, KEMXWing:
		return true
	default:
		return false
	}
}

// String returns the full suite designation, e.g.
// "MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM".
func (s Suite) String() string {
	return fmt.Sprintf("%s + %s + %s", kemName(s.KemID), kdfName(s.KDFID), aeadName(s.AEADID))
}

// KEM resolves the suite's KEM through the standard library.
func (s Suite) KEM() (stdhpke.KEM, error) { return stdhpke.NewKEM(s.KemID) }

// KDF resolves the suite's KDF through the standard library.
func (s Suite) KDF() (stdhpke.KDF, error) { return stdhpke.NewKDF(s.KDFID) }

// AEAD resolves the suite's AEAD through the standard library.
func (s Suite) AEAD() (stdhpke.AEAD, error) { return stdhpke.NewAEAD(s.AEADID) }

func (s Suite) resolve() error {
	if _, err := s.KEM(); err != nil {
		return fmt.Errorf("hpke: suite %s: %w", s, err)
	}
	if _, _, err := s.kdfAEAD(); err != nil {
		return err
	}
	return nil
}

func (s Suite) kdfAEAD() (stdhpke.KDF, stdhpke.AEAD, error) {
	kdf, err := stdhpke.NewKDF(s.KDFID)
	if err != nil {
		return nil, nil, fmt.Errorf("hpke: suite %s: resolve KDF 0x%04x: %w", s, s.KDFID, err)
	}
	aead, err := stdhpke.NewAEAD(s.AEADID)
	if err != nil {
		return nil, nil, fmt.Errorf("hpke: suite %s: resolve AEAD 0x%04x: %w", s, s.AEADID, err)
	}
	return kdf, aead, nil
}

func (s Suite) checkKemID(id uint16, what string) error {
	if id == s.KemID {
		return nil
	}
	return fmt.Errorf("hpke: %s KEM 0x%04x (%s) does not match suite %q (KEM 0x%04x)",
		what, id, kemName(id), s.Name, s.KemID)
}

// PublicKey is an HPKE encapsulation key: the public half of a KEM key pair.
// A sender with only this key can seal a message to its owner.
type PublicKey struct {
	pk stdhpke.PublicKey
}

// NewPublicKey wraps a standard-library KEM public key for use with this
// package's Seal/Open and stateful contexts.
func NewPublicKey(pk stdhpke.PublicKey) PublicKey { return PublicKey{pk: pk} }

// Bytes returns the encoded (serialized) public key.
func (pk PublicKey) Bytes() []byte {
	if pk.pk == nil {
		return nil
	}
	return pk.pk.Bytes()
}

// MarshalPEM serializes the public key to PEM under a type that names its
// KEM, e.g. "HPKE MLKEM768-X25519 Public Key".
func (pk PublicKey) MarshalPEM() ([]byte, error) {
	if pk.pk == nil {
		return nil, errors.New("hpke: nil public key")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "HPKE " + kemName(pk.pk.KEM().ID()) + " Public Key",
		Bytes: pk.Bytes(),
	}), nil
}

// PrivateKey is an HPKE decapsulation key: the secret half of a KEM key
// pair. Keep it secret!
type PrivateKey struct {
	sk stdhpke.PrivateKey
}

// NewPrivateKey wraps a standard-library KEM private key for use with this
// package's Open and stateful contexts.
func NewPrivateKey(sk stdhpke.PrivateKey) PrivateKey { return PrivateKey{sk: sk} }

// Bytes returns the encoded (serialized) private key. Note that for X25519
// the serialized form may differ from the input to NewPrivateKey — that is
// RFC 9180 §7.1.2 key clamping, not a bug.
func (sk PrivateKey) Bytes() ([]byte, error) {
	if sk.sk == nil {
		return nil, errors.New("hpke: nil private key")
	}
	return sk.sk.Bytes()
}

// Public returns the corresponding public key.
func (sk PrivateKey) Public() PublicKey {
	if sk.sk == nil {
		return PublicKey{}
	}
	return PublicKey{pk: sk.sk.PublicKey()}
}

// MarshalPrivatePEM serializes the private key to PEM under a type that
// names its KEM, e.g. "HPKE ML-KEM-768 Private Key".
func (sk PrivateKey) MarshalPrivatePEM() ([]byte, error) {
	if sk.sk == nil {
		return nil, errors.New("hpke: nil private key")
	}
	b, err := sk.Bytes()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "HPKE " + kemName(sk.sk.KEM().ID()) + " Private Key",
		Bytes: b,
	}), nil
}

// LoadPublicPEM parses a public key PEM file produced by MarshalPEM.
func LoadPublicPEM(data []byte) (PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return PublicKey{}, errors.New("hpke: no PEM block found")
	}
	kemID, err := kemIDFromPEM(block.Type, "Public Key")
	if err != nil {
		return PublicKey{}, err
	}
	kem, err := stdhpke.NewKEM(kemID)
	if err != nil {
		return PublicKey{}, fmt.Errorf("hpke: KEM 0x%04x unavailable: %w", kemID, err)
	}
	pk, err := kem.NewPublicKey(block.Bytes)
	if err != nil {
		return PublicKey{}, fmt.Errorf("hpke: parse %s public key: %w", kemName(kemID), err)
	}
	return PublicKey{pk: pk}, nil
}

// LoadPrivatePEM parses a private key PEM file produced by
// MarshalPrivatePEM.
func LoadPrivatePEM(data []byte) (PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return PrivateKey{}, errors.New("hpke: no PEM block found")
	}
	kemID, err := kemIDFromPEM(block.Type, "Private Key")
	if err != nil {
		return PrivateKey{}, err
	}
	kem, err := stdhpke.NewKEM(kemID)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("hpke: KEM 0x%04x unavailable: %w", kemID, err)
	}
	sk, err := kem.NewPrivateKey(block.Bytes)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("hpke: parse %s private key: %w", kemName(kemID), err)
	}
	return PrivateKey{sk: sk}, nil
}

func kemIDFromPEM(pemType, kind string) (uint16, error) {
	const prefix = "HPKE "
	if !strings.HasPrefix(pemType, prefix) || !strings.HasSuffix(pemType, " "+kind) {
		return 0, fmt.Errorf("hpke: expected a %q PEM, got %q", prefix+kind, pemType)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(pemType, prefix), " "+kind)
	id, ok := kemIDFromName(name)
	if !ok {
		return 0, fmt.Errorf("hpke: unknown KEM in PEM type %q", pemType)
	}
	return id, nil
}

func kemIDFromName(name string) (uint16, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "p-256":
		return KEMP256, true
	case "p-384":
		return KEMP384, true
	case "p-521":
		return KEMP521, true
	case "x25519":
		return KEMX25519, true
	case "ml-kem-768", "mlkem768", "mlkem-768":
		return KEMMLKEM768, true
	case "ml-kem-1024", "mlkem1024", "mlkem-1024":
		return KEMMLKEM1024, true
	case "mlkem768-p256", "mlkem768p256":
		return KEMMLKEM768P256, true
	case "mlkem1024-p384", "mlkem1024p384":
		return KEMMLKEM1024P384, true
	case "mlkem768-x25519", "mlkem768x25519", "x-wing", "xwing":
		return KEMXWing, true
	}
	return 0, false
}

// KeyPair is a full HPKE key pair for one suite: the recipient's public
// encapsulation key plus the secret decapsulation key.
type KeyPair struct {
	pub  PublicKey
	priv PrivateKey
}

// GenerateKey creates a fresh key pair for the suite using a
// cryptographically secure random source.
func GenerateKey(s Suite) (*KeyPair, error) {
	kem, err := s.KEM()
	if err != nil {
		return nil, fmt.Errorf("hpke: suite %s: %w", s, err)
	}
	sk, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("hpke: generate key pair: %w", err)
	}
	return &KeyPair{pub: PublicKey{pk: sk.PublicKey()}, priv: PrivateKey{sk: sk}}, nil
}

// Public returns the public encapsulation key, safe to share.
func (kp *KeyPair) Public() PublicKey { return kp.pub }

// Private returns the secret decapsulation key. Keep it secret!
func (kp *KeyPair) Private() PrivateKey { return kp.priv }

// Seal encapsulates to pk and encrypts plaintext in one call, binding the
// protocol context in info — which must match exactly on Open (HPKE's
// analogue of pqsig's signing contexts).
//
// The returned blob is the encapsulated key concatenated with the AEAD
// ciphertext, RFC 9180's one-shot wire form; pass the whole blob to Open.
// For multi-record sessions use NewSender/NewRecipient, which keep the
// encapsulated key separate from the per-record ciphertexts.
func Seal(s Suite, pk PublicKey, info, plaintext []byte) ([]byte, error) {
	if pk.pk == nil {
		return nil, errors.New("hpke: nil public key")
	}
	if err := s.checkKemID(pk.pk.KEM().ID(), "public key"); err != nil {
		return nil, err
	}
	if err := s.resolve(); err != nil {
		return nil, err
	}
	kdf, aead, err := s.kdfAEAD()
	if err != nil {
		return nil, err
	}
	return stdhpke.Seal(pk.pk, kdf, aead, info, plaintext)
}

// Open decrypts a blob produced by Seal (encapsulated key concatenated with
// the AEAD ciphertext). The info binding must match the value used at Seal
// time.
func Open(s Suite, sk PrivateKey, info, blob []byte) ([]byte, error) {
	if sk.sk == nil {
		return nil, errors.New("hpke: nil private key")
	}
	if err := s.checkKemID(sk.sk.KEM().ID(), "private key"); err != nil {
		return nil, err
	}
	if err := s.resolve(); err != nil {
		return nil, err
	}
	kdf, aead, err := s.kdfAEAD()
	if err != nil {
		return nil, err
	}
	return stdhpke.Open(sk.sk, kdf, aead, info, blob)
}

// Sender is a stateful HPKE sending context: each Seal advances a sequence
// counter used as the AEAD nonce base, and the recipient's Open calls must
// consume records in the same order.
type Sender struct {
	s *stdhpke.Sender
}

// NewSender sets up a sending context for pk. It returns the encapsulated
// key (enc) separately from the Sender, so enc can be transported once and
// many ciphertexts sealed under it — the usual pattern for a session. The
// info binding must match the recipient's.
func NewSender(s Suite, pk PublicKey, info []byte) (enc []byte, snd *Sender, err error) {
	if pk.pk == nil {
		return nil, nil, errors.New("hpke: nil public key")
	}
	if err := s.checkKemID(pk.pk.KEM().ID(), "public key"); err != nil {
		return nil, nil, err
	}
	if err := s.resolve(); err != nil {
		return nil, nil, err
	}
	kdf, aead, err := s.kdfAEAD()
	if err != nil {
		return nil, nil, err
	}
	enc, inner, err := stdhpke.NewSender(pk.pk, kdf, aead, info)
	if err != nil {
		return nil, nil, err
	}
	return enc, &Sender{s: inner}, nil
}

// Seal encrypts one record, optionally binding additional authenticated
// data (aad). Calls must be opened in the same order by the recipient.
func (snd *Sender) Seal(aad, plaintext []byte) ([]byte, error) {
	if snd == nil || snd.s == nil {
		return nil, errors.New("hpke: nil sender")
	}
	return snd.s.Seal(aad, plaintext)
}

// Export derives an application secret shared with the recipient (RFC 9180
// §7). length must be at most 65,535; the selected KDF may impose a stricter
// limit (HKDF-SHA256 caps at 8,160 bytes).
func (snd *Sender) Export(exporterContext string, length int) ([]byte, error) {
	if snd == nil || snd.s == nil {
		return nil, errors.New("hpke: nil sender")
	}
	return snd.s.Export(exporterContext, length)
}

// Recipient is a stateful HPKE receiving context, sequence-matched to a
// Sender.
type Recipient struct {
	r *stdhpke.Recipient
}

// NewRecipient sets up a receiving context for sk and an encapsulated key
// (enc) produced by NewSender (or one-shot Seal). The info binding must
// match the sender's.
func NewRecipient(s Suite, sk PrivateKey, enc, info []byte) (*Recipient, error) {
	if sk.sk == nil {
		return nil, errors.New("hpke: nil private key")
	}
	if err := s.checkKemID(sk.sk.KEM().ID(), "private key"); err != nil {
		return nil, err
	}
	if err := s.resolve(); err != nil {
		return nil, err
	}
	kdf, aead, err := s.kdfAEAD()
	if err != nil {
		return nil, err
	}
	r, err := stdhpke.NewRecipient(enc, sk.sk, kdf, aead, info)
	if err != nil {
		return nil, err
	}
	return &Recipient{r: r}, nil
}

// Open decrypts one record, optionally verifying additional authenticated
// data (aad). Records must be opened in sealing order; a failed Open does
// not advance the sequence counter.
func (r *Recipient) Open(aad, ciphertext []byte) ([]byte, error) {
	if r == nil || r.r == nil {
		return nil, errors.New("hpke: nil recipient")
	}
	return r.r.Open(aad, ciphertext)
}

// Export derives the same application secret as the sender's Export (RFC
// 9180 §7). length must be at most 65,535; the selected KDF may impose a
// stricter limit.
func (r *Recipient) Export(exporterContext string, length int) ([]byte, error) {
	if r == nil || r.r == nil {
		return nil, errors.New("hpke: nil recipient")
	}
	return r.r.Export(exporterContext, length)
}

func kemName(id uint16) string {
	switch id {
	case KEMP256:
		return "P-256"
	case KEMP384:
		return "P-384"
	case KEMP521:
		return "P-521"
	case KEMX25519:
		return "X25519"
	case KEMMLKEM768:
		return "ML-KEM-768"
	case KEMMLKEM1024:
		return "ML-KEM-1024"
	case KEMMLKEM768P256:
		return "MLKEM768-P256"
	case KEMMLKEM1024P384:
		return "MLKEM1024-P384"
	case KEMXWing:
		return "MLKEM768-X25519"
	default:
		return fmt.Sprintf("KEM-0x%04x", id)
	}
}

func kdfName(id uint16) string {
	switch id {
	case KDFHKDFSHA256:
		return "HKDF-SHA256"
	case KDFHKDFSHA384:
		return "HKDF-SHA384"
	case KDFHKDFSHA512:
		return "HKDF-SHA512"
	case KDFSHAKE128:
		return "SHAKE128"
	case KDFSHAKE256:
		return "SHAKE256"
	default:
		return fmt.Sprintf("KDF-0x%04x", id)
	}
}

func aeadName(id uint16) string {
	switch id {
	case AEADAES128GCM:
		return "AES-128-GCM"
	case AEADAES256GCM:
		return "AES-256-GCM"
	case AEADChaCha20Poly1305:
		return "ChaCha20Poly1305"
	case AEADExportOnly:
		return "Export-only"
	default:
		return fmt.Sprintf("AEAD-0x%04x", id)
	}
}
