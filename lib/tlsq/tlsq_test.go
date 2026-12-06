package tlsq

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestHybridTLSHandshake(t *testing.T) {
	cert, err := SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	lis, err := tls.Listen("tcp", "127.0.0.1:0", StrictServerConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	errCh := make(chan error, 1)
	go func() {
		c, e := lis.Accept()
		if e != nil {
			errCh <- e
			return
		}
		defer c.Close()
		errCh <- c.(*tls.Conn).Handshake()
	}()
	c, err := tls.Dial("tcp", lis.Addr().String(), ClientConfig("localhost", pool, false))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	state := c.ConnectionState()
	if state.Version != tls.VersionTLS13 || !IsPostQuantumGroup(state.CurveID) {
		t.Fatalf("unexpected TLS state: %s", Inspect(&state).Group.Name)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}
