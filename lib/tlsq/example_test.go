// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package tlsq_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

// ExampleGroupInfo names the key exchange groups Go can negotiate, including
// the post-quantum hybrids. Unknown IDs get a placeholder and PostQuantum=false.
func ExampleGroupInfo() {
	for _, id := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024} {
		g := tlsq.GroupInfo(id)
		fmt.Printf("%s pq=%t — %s\n", g.Name, g.PostQuantum, g.Description)
	}
	// Output:
	// X25519 pq=false — classical elliptic curve Diffie-Hellman (Curve25519)
	// X25519MLKEM768 pq=true — hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)
	// SecP384r1MLKEM1024 pq=true — hybrid P-384 ECDH + ML-KEM-1024
}

// ExampleServerConfig shows the golden rule in code: build the server config
// with tlsq and never set CurvePreferences, so Go's defaults — which include
// the X25519MLKEM768 post-quantum hybrid — stay in effect.
func ExampleServerConfig() {
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, 90*24*time.Hour)
	if err != nil {
		panic(err)
	}
	cfg := tlsq.ServerConfig(cert)
	fmt.Println("CurvePreferences unset:", cfg.CurvePreferences == nil)
	fmt.Println("MinVersion is TLS 1.2:", cfg.MinVersion == tls.VersionTLS12)
	strict := tlsq.StrictServerConfig(cert)
	fmt.Println("strict requires TLS 1.3:", strict.MinVersion == tls.VersionTLS13 && strict.MaxVersion == tls.VersionTLS13)
	// Output:
	// CurvePreferences unset: true
	// MinVersion is TLS 1.2: true
	// strict requires TLS 1.3: true
}

// ExampleSelfSigned bootstraps a self-signed ECDSA P-256 certificate for
// development. The certificate signature stays classical for compatibility;
// the key exchange is what carries the post-quantum protection (see the
// Certificate Signing wiki page for ML-DSA certificates).
func ExampleSelfSigned() {
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		panic(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		panic(err)
	}
	fmt.Println("algorithm:", leaf.PublicKeyAlgorithm)
	fmt.Println("DNS names:", leaf.DNSNames)
	fmt.Println("IP addresses:", leaf.IPAddresses)
	// Output:
	// algorithm: ECDSA
	// DNS names: [localhost]
	// IP addresses: [127.0.0.1]
}
