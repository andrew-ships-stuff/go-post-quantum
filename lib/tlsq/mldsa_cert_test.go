package tlsq

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestMLDSACertificateAndHybridTLSHandshake(t *testing.T) {
	caPEM, caKey, err := CreateMLDSACA(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, leafKey, err := SignMLDSAServerCertificate(caPEM, caKey,
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(leafPEM, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", StrictServerConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			err = conn.(*tls.Conn).Handshake()
		}
		serverErr <- err
	}()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load CA")
	}
	clientCfg := ClientConfig("localhost", roots, false)
	clientCfg.MinVersion = tls.VersionTLS13
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
		t.Fatal("TLS 1.3 certificate chain was not verified")
	}
	if state.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("certificate signature = %s", state.PeerCertificates[0].SignatureAlgorithm)
	}
	if !IsPostQuantumGroup(state.CurveID) {
		t.Fatalf("negotiated classical group %s", GroupInfo(state.CurveID).Name)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestMLDSACertificateRejectsWrongCAKey(t *testing.T) {
	caPEM, _, err := CreateMLDSACA(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongKey, err := CreateMLDSACA(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SignMLDSAServerCertificate(caPEM, wrongKey, []string{"localhost"}, nil, time.Hour); err == nil {
		t.Fatal("accepted a different CA private key")
	}
}
