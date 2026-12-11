package tlsq

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"time"
)

// CreateMLDSACA creates a local ML-DSA-65 X.509 CA using Go 1.27's standard
// library. The returned private key is PKCS#8 PEM and must remain private.
func CreateMLDSACA(validity time.Duration) (certPEM, keyPEM []byte, err error) {
	if validity <= 0 {
		return nil, nil, fmt.Errorf("tlsq: CA validity must be positive")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "gopq local ML-DSA-65 CA"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		SignatureAlgorithm: x509.MLDSA65,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.PublicKey(), key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = marshalPrivateKeyPEM(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, err
}

// SignMLDSAServerCertificate issues an ML-DSA-65 TLS server certificate with
// explicit SANs under a matching ML-DSA-65 CA. TLS 1.3 peers must support
// the ML-DSA handshake signature; PQ key exchange is negotiated separately.
// The CA certificate must pass ValidateMLDSACertificate (RFC 9881 section 5
// keyUsage rules), and the issued leaf is validated before it is returned.
func SignMLDSAServerCertificate(caCertPEM, caKeyPEM []byte, dnsNames []string, ipAddresses []net.IP, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	if validity <= 0 || (len(dnsNames) == 0 && len(ipAddresses) == 0) {
		return nil, nil, fmt.Errorf("tlsq: positive validity and a DNS or IP SAN are required")
	}
	block, _ := pem.Decode(caCertPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("tlsq: invalid CA certificate PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.SignatureAlgorithm != x509.MLDSA65 {
		return nil, nil, fmt.Errorf("tlsq: certificate is not an ML-DSA-65 signing CA")
	}
	if err := ValidateMLDSACertificate(ca); err != nil {
		return nil, nil, err
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, nil, fmt.Errorf("tlsq: invalid ML-DSA CA private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	caKey, ok := parsed.(*mldsa.PrivateKey)
	if err != nil || !ok || !caKey.PublicKey().Equal(ca.PublicKey) || caKey.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, nil, fmt.Errorf("tlsq: ML-DSA CA key does not match certificate")
	}
	now := time.Now()
	if now.Before(ca.NotBefore) || now.Add(validity).After(ca.NotAfter) {
		return nil, nil, fmt.Errorf("tlsq: leaf validity is outside CA validity")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else {
		cn = ipAddresses[0].String()
	}
	leaf := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), dnsNames...),
		IPAddresses:           append([]net.IP(nil), ipAddresses...),
		SignatureAlgorithm:    x509.MLDSA65,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.PublicKey(), caKey)
	if err != nil {
		return nil, nil, err
	}
	issued, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("tlsq: internal error re-parsing issued certificate: %w", err)
	}
	if err := ValidateMLDSACertificate(issued); err != nil {
		return nil, nil, fmt.Errorf("tlsq: internal error, issued leaf is not RFC 9881 conformant: %w", err)
	}
	keyPEM, err = marshalPrivateKeyPEM(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, err
}
