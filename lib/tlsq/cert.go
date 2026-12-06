package tlsq

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// SelfSigned generates a self-signed certificate for the given hostnames and
// IP addresses, signed with ECDSA P-256.
//
// Note: the certificate itself is signed with a classical algorithm. That is
// deliberate and fine: X.509 PKIX (and Go's crypto/x509) does not yet support
// ML-DSA certificates, and the certificate is not the part Shor's algorithm
// attacks in a TLS session — the key exchange is. What matters for quantum
// safety of the session is the negotiated key exchange group (see X25519MLKEM768),
// not the certificate signature algorithm. For fully post-quantum PKI today
// you would need a non-standard stack (e.g. OQS builds of OpenSSL with
// SPHINCS+/Falcon certificates); that is out of scope for the Go stdlib path.
func SelfSigned(hostnames []string, ips []string, validity time.Duration) (tls.Certificate, error) {
	if validity <= 0 {
		validity = 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsq: generate ECDSA key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsq: generate serial: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"go-post-quantum (self-signed demo)"},
			CommonName:   commonName(hostnames, ips),
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range hostnames {
		template.DNSNames = append(template.DNSNames, h)
	}
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return tls.Certificate{}, fmt.Errorf("tlsq: invalid IP address %q", ip)
		}
		template.IPAddresses = append(template.IPAddresses, parsed)
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsq: create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsq: marshal key: %w", err)
	}
	return tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

// DefaultCertDir is where demo certificates are stored relative to the
// working directory.
const DefaultCertDir = "certs"

// EnsureCertFiles returns paths to a certificate/key pair in dir, generating
// a fresh self-signed certificate (valid for validity, default 90 days) if
// one does not already exist. It is the zero-config bootstrap used by the
// examples and Docker images.
func EnsureCertFiles(dir string, hostnames []string, ips []string, validity time.Duration) (certFile, keyFile string, created bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", false, fmt.Errorf("tlsq: create cert dir: %w", err)
	}
	certFile = filepath.Join(dir, "server.crt")
	keyFile = filepath.Join(dir, "server.key")
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return certFile, keyFile, false, nil
		}
	}
	cert, err := SelfSigned(hostnames, ips, validity)
	if err != nil {
		return "", "", false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyPEM, err := marshalPrivateKeyPEM(cert.PrivateKey)
	if err != nil {
		return "", "", false, err
	}
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return "", "", false, fmt.Errorf("tlsq: write cert: %w", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return "", "", false, fmt.Errorf("tlsq: write key: %w", err)
	}
	return certFile, keyFile, true, nil
}

// LoadCert loads a certificate/key pair from PEM files.
func LoadCert(certFile, keyFile string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsq: load certificate: %w", err)
	}
	return cert, nil
}

// LoadCertPool loads a PEM bundle into an x509 CertPool (for clients that
// must trust self-signed or private CAs).
func LoadCertPool(certFiles ...string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, f := range certFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("tlsq: read %s: %w", f, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("tlsq: no certificates found in %s", f)
		}
	}
	return pool, nil
}

func marshalPrivateKeyPEM(key any) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	default:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

func commonName(hostnames, ips []string) string {
	if len(hostnames) > 0 {
		return hostnames[0]
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return "localhost"
}

// FingerprintSHA256 returns the short "sha256:<hex>" fingerprint of data,
// the same format used by SSH and certificate pinning tooling.
func FingerprintSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	// Group into pairs for readability, like ssh-keygen -lf output styles.
	var b []byte
	for i := 0; i < len(hexSum); i += 2 {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, hexSum[i:i+2]...)
	}
	return "sha256:" + string(b)
}
