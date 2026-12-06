package pqchan

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func TestBadHandshakeSignatureDoesNotPoisonTOFU(t *testing.T) {
	server, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	trust, err := TrustTOFU(filepath.Join(t.TempDir(), "server-trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen("127.0.0.1:0", Options{Identity: server, Trust: trust})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	result := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if c != nil {
			c.Close()
		}
		result <- err
	}()
	init, err := hybrid.NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	body := hello1Body(attacker.Params, nonce, init.Public(), attacker.Public().Bytes())
	sig, err := attacker.Sign(body, helloContext)
	if err != nil {
		t.Fatal(err)
	}
	frame := buildHello1(nonce, attacker.Params, init.Public(), attacker.Public().Bytes(), sig)
	frame[len(frame)-1] ^= 1
	nc, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(frame); err != nil {
		t.Fatal(err)
	}
	nc.Close()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "signature invalid") {
			t.Fatalf("wanted signature rejection, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake did not finish")
	}
	if got := trust.Trusted(); len(got) != 0 {
		t.Fatalf("invalid signature pinned identity: %v", got)
	}
}
