package tlsq

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"
	"time"
)

func TestSignedServerCertificateSANAndTrust(t *testing.T) {
	caPEM, keyPEM, err := CreateDemoCA(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, leafKey, err := SignServerCertificate(caPEM, keyPEM,
		[]string{"demo-gopq.gopq-demo.svc", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(leafPEM, leafKey); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(leafPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("leaf has incorrect CA or key usage")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "demo-gopq.gopq-demo.svc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "wrong.svc"}); err == nil {
		t.Fatal("wrong DNS name accepted")
	}
	if _, _, err := SignServerCertificate(caPEM, keyPEM, nil, nil, time.Hour); err == nil {
		t.Fatal("leaf without SAN accepted")
	}
	if _, _, err := SignServerCertificate(caPEM, keyPEM, nil, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour); err != nil {
		t.Fatalf("IP-only SAN: %v", err)
	}
}
