package cmd

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

func TestProbeTLSVerifiesMLDSACertificateAndPQGroup(t *testing.T) {
	caPEM, caKey, err := tlsq.CreateMLDSACA(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, leafKey, err := tlsq.SignMLDSAServerCertificate(caPEM, caKey,
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(leafPEM, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = tlsq.StrictServerConfig(cert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	result, err := probeTLS(srv.Listener.Addr().String(), 5*time.Second, roots, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !result.CertVerified || result.CertSignature != "ML-DSA-65" || result.CertPublicKey != "ML-DSA" || !result.PostQuantum {
		t.Fatalf("unexpected TLS posture: %+v", result)
	}
	if _, err := probeTLS(srv.Listener.Addr().String(), 5*time.Second, x509.NewCertPool(), false, false); err == nil {
		t.Fatal("accepted untrusted certificate")
	}
	result, err = probeTLS(srv.Listener.Addr().String(), 5*time.Second, nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.CertVerified {
		t.Fatal("insecure probe reported verified certificate")
	}
}
