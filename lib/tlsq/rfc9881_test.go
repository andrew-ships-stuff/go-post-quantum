package tlsq

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// rfc9881SelfSigned builds a self-signed certificate for a runtime-generated
// key pair with the given keyUsage bits and extra extensions.
func rfc9881SelfSigned(t *testing.T, pub, priv any, ku x509.KeyUsage, extra ...pkix.Extension) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "rfc9881-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              ku,
		ExtraExtensions:       extra,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestValidateMLDSACertificateAcceptsConformant(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		leaf := rfc9881SelfSigned(t, key.PublicKey(), key, x509.KeyUsageDigitalSignature)
		if err := ValidateMLDSACertificate(leaf); err != nil {
			t.Errorf("%v leaf: %v", params, err)
		}
		ca := rfc9881SelfSigned(t, key.PublicKey(), key, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
		if err := ValidateMLDSACertificate(ca); err != nil {
			t.Errorf("%v CA: %v", params, err)
		}
	}
}

func TestValidateMLDSACertificateAllowsAbsentKeyUsage(t *testing.T) {
	// RFC 9881 section 5 constrains keyUsage only when the extension is
	// present; Go omits it entirely for a zero KeyUsage.
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cert := rfc9881SelfSigned(t, key.PublicKey(), key, 0)
	if err := ValidateMLDSACertificate(cert); err != nil {
		t.Fatalf("absent keyUsage rejected: %v", err)
	}
}

func TestValidateMLDSACertificateRejectsForbiddenKeyUsage(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cases := []x509.KeyUsage{
		x509.KeyUsageKeyEncipherment,
		x509.KeyUsageDataEncipherment,
		x509.KeyUsageKeyAgreement,
		x509.KeyUsageEncipherOnly,
		x509.KeyUsageDecipherOnly,
		x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	for _, ku := range cases {
		cert := rfc9881SelfSigned(t, key.PublicKey(), key, ku)
		if err := ValidateMLDSACertificate(cert); err == nil {
			t.Errorf("keyUsage %v: accepted forbidden bits", ku)
		} else if !strings.Contains(err.Error(), "RFC 9881") {
			t.Errorf("keyUsage %v: error does not cite RFC 9881: %v", ku, err)
		}
	}
}

func TestValidateMLDSACertificateRejectsNoSigningPurpose(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	// Bit 9 is undefined by RFC 5280: the extension is present but sets
	// none of the four purposes RFC 9881 section 5 allows.
	cert := rfc9881SelfSigned(t, key.PublicKey(), key, x509.KeyUsage(1<<9))
	if err := ValidateMLDSACertificate(cert); err == nil {
		t.Fatal("accepted keyUsage with no signing purpose")
	}
	// An explicitly present but empty keyUsage extension is the same case;
	// Go only emits one through ExtraExtensions because a zero KeyUsage
	// template field omits the extension.
	empty := pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 15},
		Critical: true,
		Value:    []byte{0x03, 0x01, 0x00}, // BIT STRING, zero bits
	}
	cert = rfc9881SelfSigned(t, key.PublicKey(), key, 0, empty)
	if err := ValidateMLDSACertificate(cert); err == nil {
		t.Fatal("accepted present-but-empty keyUsage extension")
	}
}

func TestValidateMLDSACertificateRejectsNonMLDSA(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := rfc9881SelfSigned(t, ecKey.Public(), ecKey, x509.KeyUsageDigitalSignature)
	err = ValidateMLDSACertificate(cert)
	if err == nil || !strings.Contains(err.Error(), "not ML-DSA") {
		t.Fatalf("ECDSA certificate: want not-ML-DSA rejection, got %v", err)
	}

	// Cross-algorithm issuance: an ML-DSA CA signing an ECDSA subject key is
	// legal X.509, but the leaf is still not an ML-DSA certificate, and the
	// validator must key off the subject key, not the issuing algorithm.
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	caCert := rfc9881SelfSigned(t, caKey.PublicKey(), caKey, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "cross-algorithm"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, ecKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMLDSACertificate(leaf); err == nil {
		t.Fatal("accepted ECDSA subject key issued by an ML-DSA CA")
	}
}

func TestValidateMLDSACertificateRejectsNil(t *testing.T) {
	if err := ValidateMLDSACertificate(nil); err == nil {
		t.Fatal("accepted nil certificate")
	}
}

func TestSignMLDSAServerCertificateRejectsNonConformantCA(t *testing.T) {
	// A CA whose keyUsage mixes keyCertSign with the forbidden
	// keyEncipherment bit violates RFC 9881 section 5 and must not issue.
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	caCert := rfc9881SelfSigned(t, caKey.PublicKey(), caKey,
		x509.KeyUsageCertSign|x509.KeyUsageCRLSign|x509.KeyUsageKeyEncipherment)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	keyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	_, _, err = SignMLDSAServerCertificate(caPEM, keyPEM, []string{"localhost"}, nil, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "RFC 9881") {
		t.Fatalf("want RFC 9881 rejection of the CA, got %v", err)
	}
}
