// Package tlsq provides helpers for configuring and inspecting quantum-safe
// TLS connections with the Go standard library.
//
// # Why TLS key exchange matters
//
// Symmetric encryption used in TLS record protection (AES-256-GCM,
// ChaCha20-Poly1305) is believed to be secure against quantum computers. The
// vulnerable part is the key exchange: Shor's algorithm breaks finite-field
// and elliptic-curve Diffie-Hellman (RSA, DHE, ECDHE with X25519/P-256...).
// "Harvest now, decrypt later" attacks mean traffic recorded today can be
// decrypted once a cryptographically relevant quantum computer exists, so
// services exchanging long-lived secrets should adopt post-quantum key
// exchange now.
//
// # What Go gives you
//
//   - Go 1.23 introduced the experimental X25519Kyber768Draft00 hybrid curve
//     (ID 0x6399). See Gil Adda's article "Post Quantum Cryptography Web
//     Server in Go 1.23" (CyberArk Engineering, Sep 2024).
//   - Go 1.24 finalized it as X25519MLKEM768 (IANA group 0x11ec / 4588), a
//     hybrid of classical X25519 ECDH and ML-KEM-768 (FIPS 203, formerly
//     Kyber), and added crypto/mlkem.
//   - Go 1.27 added crypto/mldsa (ML-DSA / FIPS 204 signatures), the public
//     tls.ConnectionState.CurveID field (no more reflection hacks to learn
//     which group was negotiated), and the standalone MLKEM1024 group.
//
// # The golden rule
//
// Leave tls.Config.CurvePreferences unset for Go's defaults. When nil, Go
// uses its default group list, which includes the post-quantum hybrid
// X25519MLKEM768 for TLS 1.3 (since Go 1.24). Setting CurvePreferences to a
// classical-only list silently disables post-quantum key
// exchange. This package's ServerConfig/ClientConfig therefore never touch
// CurvePreferences.
//
// Escape hatches: GODEBUG=tlsmlkem=0 disables the hybrid group process-wide
// (useful for debugging); GODEBUG=tlssecpmlkem=0 disables the NIST-curve
// hybrids.
package tlsq

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
)

// Group describes a TLS key exchange group (a.k.a. "curve", a historical
// name — TLS 1.3 groups include post-quantum KEMs that are not curves).
type Group struct {
	// ID is the numeric IANA TLS group ID.
	ID tls.CurveID
	// Name is the conventional name, e.g. "X25519MLKEM768".
	Name string
	// Description explains the construction, e.g. "hybrid X25519 ECDH +
	// ML-KEM-768 (FIPS 203)".
	Description string
	// PostQuantum reports whether the group resists quantum computers.
	PostQuantum bool
}

// Known group IDs, including the historical Go 1.23 draft hybrid curve.
const (
	// X25519Kyber768Draft00 was the experimental Go 1.23 hybrid curve ID
	// (0x6399). It was superseded by the finalized X25519MLKEM768 in Go
	// 1.24 and is kept here only so old captures/stacks can be named.
	X25519Kyber768Draft00 tls.CurveID = 0x6399
)

// GroupInfo returns a description of the given TLS group ID. Unknown groups
// are reported with a placeholder name and PostQuantum=false unless they
// match a known post-quantum range.
func GroupInfo(id tls.CurveID) Group {
	switch id {
	case tls.CurveP256:
		return Group{id, "secp256r1 (P-256)", "classical elliptic curve Diffie-Hellman", false}
	case tls.CurveP384:
		return Group{id, "secp384r1 (P-384)", "classical elliptic curve Diffie-Hellman", false}
	case tls.CurveP521:
		return Group{id, "secp521r1 (P-521)", "classical elliptic curve Diffie-Hellman", false}
	case tls.X25519:
		return Group{id, "X25519", "classical elliptic curve Diffie-Hellman (Curve25519)", false}
	case X25519Kyber768Draft00:
		return Group{id, "X25519Kyber768Draft00", "experimental Go 1.23 hybrid X25519 + Kyber-768 draft", true}
	case tls.SecP256r1MLKEM768:
		return Group{id, "SecP256r1MLKEM768", "hybrid P-256 ECDH + ML-KEM-768", true}
	case tls.X25519MLKEM768:
		return Group{id, "X25519MLKEM768", "hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)", true}
	case tls.SecP384r1MLKEM1024:
		return Group{id, "SecP384r1MLKEM1024", "hybrid P-384 ECDH + ML-KEM-1024", true}
	case tls.MLKEM1024:
		return Group{id, "ML-KEM-1024", "standalone ML-KEM-1024 (FIPS 203), no classical component", true}
	default:
		return Group{id, fmt.Sprintf("unknown(0x%x)", uint16(id)), "unrecognized key exchange group", false}
	}
}

// IsPostQuantumGroup reports whether the group ID corresponds to a
// post-quantum (or hybrid post-quantum) key exchange.
func IsPostQuantumGroup(id tls.CurveID) bool {
	return GroupInfo(id).PostQuantum
}

// Connection is a human- and machine-readable summary of a TLS connection's
// security properties, centered on the negotiated key exchange group.
type Connection struct {
	// Version is the negotiated TLS version name, e.g. "TLS 1.3".
	Version string `json:"version"`
	// CipherSuite is the negotiated cipher suite name.
	CipherSuite string `json:"cipher_suite"`
	// CipherSuiteID is the numeric cipher suite ID.
	CipherSuiteID uint16 `json:"cipher_suite_id"`
	// Group describes the negotiated key exchange group.
	Group Group `json:"group"`
	// ServerName is the SNI value, when known.
	ServerName string `json:"server_name,omitempty"`
	// NegotiatedProtocol is the ALPN protocol, when negotiated.
	NegotiatedProtocol string `json:"negotiated_protocol,omitempty"`
	// PeerCertificateFingerprint is the SHA-256 fingerprint of the peer's
	// leaf certificate, when available.
	PeerCertificateFingerprint string `json:"peer_certificate_fingerprint,omitempty"`
}

// Inspect summarizes a TLS connection state. It is safe on both client and
// server side. Since Go 1.27 the negotiated group is available directly via
// ConnectionState.CurveID — no reflection required.
func Inspect(cs *tls.ConnectionState) Connection {
	if cs == nil {
		return Connection{}
	}
	c := Connection{
		Version:            VersionName(cs.Version),
		CipherSuite:        tls.CipherSuiteName(cs.CipherSuite),
		CipherSuiteID:      cs.CipherSuite,
		Group:              GroupInfo(cs.CurveID),
		ServerName:         cs.ServerName,
		NegotiatedProtocol: cs.NegotiatedProtocol,
	}
	if len(cs.PeerCertificates) > 0 {
		c.PeerCertificateFingerprint = FingerprintSHA256(cs.PeerCertificates[0].Raw)
	}
	return c
}

// InspectHTTP extracts connection info from an incoming or outgoing HTTP
// request served over TLS.
func InspectHTTP(r *http.Request) (Connection, error) {
	if r == nil || r.TLS == nil {
		return Connection{}, fmt.Errorf("tlsq: request is not a TLS connection")
	}
	return Inspect(r.TLS), nil
}

// VersionName maps a TLS version constant to its conventional name.
func VersionName(v uint16) string {
	switch v {
	case tls.VersionSSL30:
		return "SSL 3.0"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown(0x%04x)", v)
	}
}

// ServerConfig returns a *tls.Config for an HTTP(S) server using Go's
// PQ-capable default group list:
//
//   - CurvePreferences is intentionally left nil so Go's defaults apply,
//     which include the X25519MLKEM768 post-quantum hybrid for TLS 1.3.
//     An explicit classical-only list excludes post-quantum key exchange.
//   - MinVersion is TLS 1.2 for compatibility. Post-quantum hybrid groups are
//     TLS 1.3-only mechanisms; TLS 1.2 clients still connect (with classical
//     key exchange). Use StrictServerConfig to require PQ key exchange.
//   - Certificates must contain the server's leaf certificate and chain.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// CurvePreferences deliberately unset: nil enables Go's default
		// group list, which includes X25519MLKEM768 (hybrid post-quantum).
	}
}

// StrictServerConfig requires TLS 1.3 and rejects negotiated classical
// groups. Use it when you need PQ key exchange on every accepted connection.
func StrictServerConfig(cert tls.Certificate) *tls.Config {
	cfg := ServerConfig(cert)
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !IsPostQuantumGroup(cs.CurveID) {
			return fmt.Errorf("tlsq: negotiated non-post-quantum group %s", GroupInfo(cs.CurveID).Name)
		}
		return nil
	}
	return cfg
}

// ClientConfig returns a *tls.Config for clients that opts into
// post-quantum key exchange by using Go's defaults (CurvePreferences unset).
// When rootCAs is nil, the system pool is used. When insecure is true,
// certificate verification is skipped (demo/testing only!).
func ClientConfig(serverName string, rootCAs *x509.CertPool, insecure bool) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecure, //nolint:gosec // demo knob, documented above
		MinVersion:         tls.VersionTLS12,
		// CurvePreferences deliberately unset: nil enables Go's default
		// group list, which includes X25519MLKEM768 (hybrid post-quantum).
	}
}

// Notice returns a short human-readable explanation of the current
// quantum-safe posture, for banners and CLI output.
func Notice() string {
	var b strings.Builder
	b.WriteString("Post-quantum TLS capability:\n")
	b.WriteString("  - Go's default TLS group list includes X25519MLKEM768,\n")
	b.WriteString("    a hybrid of classical X25519 and post-quantum ML-KEM-768\n")
	b.WriteString("    (FIPS 203), offered automatically on TLS 1.3 connections.\n")
	b.WriteString("  - Keep tls.Config.CurvePreferences unset (nil) for defaults.\n")
	b.WriteString("    An explicit classical-only list disables PQ key exchange.\n")
	b.WriteString("  - Inspect the negotiated group; TLS 1.3 alone does not require PQ.\n")
	b.WriteString("  - Debug switch: GODEBUG=tlsmlkem=0 disables the hybrid group.\n")
	return b.String()
}
