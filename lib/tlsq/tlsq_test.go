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

func TestStrictServerRejectsClassicalTLS13Group(t *testing.T) {
	cert, err := SelfSigned([]string{"localhost"}, nil, time.Hour)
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
	serverDone := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		serverDone <- conn.(*tls.Conn).Handshake()
	}()
	clientCfg := ClientConfig("localhost", pool, false)
	clientCfg.MinVersion = tls.VersionTLS13
	clientCfg.MaxVersion = tls.VersionTLS13
	clientCfg.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, clientErr := tls.Dial("tcp", lis.Addr().String(), clientCfg)
	if conn != nil {
		defer conn.Close()
	}
	if err := <-serverDone; err == nil {
		t.Fatal("strict server handshake unexpectedly succeeded")
	}
	// A TLS client can receive the server Finished before the server rejects
	// its Finished. If Dial reported success, the first read must fail.
	if clientErr == nil {
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [1]byte
		if _, err := conn.Read(buf[:]); err == nil {
			t.Fatal("strict server delivered application data to a classical client")
		}
	}
}
