package tlsq

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// oidKeyUsage is the RFC 5280 keyUsage extension OID (2.5.29.15).
var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// ValidateMLDSACertificate reports whether cert is a conformant ML-DSA
// certificate under RFC 9881 ("Internet X.509 Public Key Infrastructure —
// Algorithm Identifiers for the Module-Lattice-Based Digital Signature
// Algorithm (ML-DSA)").
//
// Go's crypto/x509 already enforces the RFC 9881 encoding rules of
// sections 2–4: ML-DSA certificates must use the OIDs
// 2.16.840.1.101.3.4.3.17/18/19 (ML-DSA-44/65/87) with absent parameters
// and the fixed public-key sizes, and the standard library refuses to
// parse HashML-DSA keys, which section 8.3 bars from PKIX. The section 5
// keyUsage rules are not enforced by the standard library, so run this
// check on certificates that arrive from an untrusted source:
//
//   - When the keyUsage extension is present, at least one of
//     digitalSignature, nonRepudiation (Go: KeyUsageContentCommitment),
//     keyCertSign, or cRLSign MUST be set.
//   - keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, and
//     decipherOnly MUST NOT be set: ML-DSA keys cannot establish keys or
//     encrypt data.
//
// An absent keyUsage extension is permitted — RFC 9881 section 5
// constrains the extension only when it is present, and RFC 5280 does not
// require it — although the issuance helpers in this package always set
// it. The issuing CA's signature algorithm is deliberately not
// constrained: X.509 allows a certificate whose subject key is ML-DSA to
// be issued by a CA of another algorithm, and only the subject key
// decides RFC 9881 applicability.
func ValidateMLDSACertificate(cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("tlsq: nil certificate")
	}
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("tlsq: subject public key is %v, not ML-DSA; RFC 9881 applies to ML-DSA-44/65/87 certificates only", cert.PublicKeyAlgorithm)
	}
	hasKeyUsage := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidKeyUsage) {
			hasKeyUsage = true
			break
		}
	}
	if !hasKeyUsage {
		return nil
	}
	const signing = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
		x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	const forbidden = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment |
		x509.KeyUsageKeyAgreement | x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly
	if cert.KeyUsage&signing == 0 {
		return fmt.Errorf("tlsq: keyUsage %v sets none of digitalSignature, nonRepudiation, keyCertSign, cRLSign; RFC 9881 section 5 requires at least one", cert.KeyUsage)
	}
	if bad := cert.KeyUsage & forbidden; bad != 0 {
		return fmt.Errorf("tlsq: keyUsage %v sets bits that ML-DSA keys cannot use (keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly); RFC 9881 section 5 forbids them", cert.KeyUsage)
	}
	return nil
}
