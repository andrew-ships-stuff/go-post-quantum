package pqchan_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func testIdentity(t *testing.T) *pqsig.KeyPair {
	t.Helper()
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return kp
}

type ping struct {
	Msg  string `json:"msg"`
	Seq  int    `json:"seq"`
	Blob []byte `json:"blob,omitempty"`
}

func TestHandshakeAndMessaging(t *testing.T) {
	serverKP := testIdentity(t)
	clientKP := testIdentity(t)

	l, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    pqchan.TrustKeys(clientKP.Public()),
		Logger:   log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	type accepted struct {
		conn *pqchan.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := l.Accept()
		ch <- accepted{c, err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := pqchan.Dial(ctx, l.Addr().String(), pqchan.Options{
		Identity: clientKP,
		Trust:    pqchan.TrustKeys(serverKP.Public()),
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	srv := <-ch
	if srv.err != nil {
		t.Fatalf("accept: %v", srv.err)
	}
	defer srv.conn.Close()

	// Transcript hashes must match on both sides.
	if client.Info().TranscriptHash != srv.conn.Info().TranscriptHash {
		t.Errorf("transcript mismatch:\n client: %s\n server: %s",
			client.Info().TranscriptHash, srv.conn.Info().TranscriptHash)
	}
	// Fingerprints must be cross-consistent: each side sees the *other's* key.
	if client.Info().RemoteIdentityFingerprint != serverKP.Public().Fingerprint() {
		t.Errorf("client sees wrong remote fingerprint: got %s want %s",
			client.Info().RemoteIdentityFingerprint, serverKP.Public().Fingerprint())
	}
	if srv.conn.Info().RemoteIdentityFingerprint != clientKP.Public().Fingerprint() {
		t.Errorf("server sees wrong remote fingerprint: got %s want %s",
			srv.conn.Info().RemoteIdentityFingerprint, clientKP.Public().Fingerprint())
	}
	if client.Info().Role != "client" || srv.conn.Info().Role != "server" {
		t.Errorf("roles wrong: %s / %s", client.Info().Role, srv.conn.Info().Role)
	}

	// Client → server message.
	blob := make([]byte, 1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	if err := client.Send(ping{Msg: "hello pq", Seq: 1, Blob: blob}); err != nil {
		t.Fatalf("send: %v", err)
	}
	var got ping
	if err := srv.conn.Recv(&got); err != nil {
		t.Fatalf("recv: %v", err)
	}
	if got.Msg != "hello pq" || got.Seq != 1 || !bytes.Equal(got.Blob, blob) {
		t.Errorf("message mismatch: %+v", got)
	}

	// Server → client message (direction-separated keys).
	if err := srv.conn.Send(ping{Msg: "world", Seq: 2}); err != nil {
		t.Fatalf("server send: %v", err)
	}
	var got2 ping
	if err := client.Recv(&got2); err != nil {
		t.Fatalf("client recv: %v", err)
	}
	if got2.Msg != "world" || got2.Seq != 2 {
		t.Errorf("reverse message mismatch: %+v", got2)
	}

	// Many messages in sequence (sequence-number handling).
	for i := 3; i < 50; i++ {
		if err := client.Send(ping{Msg: "bulk", Seq: i}); err != nil {
			t.Fatalf("bulk send %d: %v", i, err)
		}
		var m ping
		if err := srv.conn.Recv(&m); err != nil {
			t.Fatalf("bulk recv %d: %v", i, err)
		}
		if m.Seq != i {
			t.Fatalf("bulk seq mismatch: got %d want %d", m.Seq, i)
		}
	}

	t.Logf("client handshake info:\n%s", client.Info())
}

func TestHandshakeDeadlineDoesNotExpireChannel(t *testing.T) {
	serverKP := testIdentity(t)
	clientKP := testIdentity(t)
	const handshakeTimeout = time.Second
	l, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP, Trust: pqchan.TrustKeys(clientKP.Public()),
		HandshakeTimeout: handshakeTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type result struct {
		conn *pqchan.Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		conn, err := l.Accept()
		accepted <- result{conn, err}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	client, err := pqchan.Dial(ctx, l.Addr().String(), pqchan.Options{
		Identity: clientKP, Trust: pqchan.TrustKeys(serverKP.Public()),
		HandshakeTimeout: handshakeTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	if server.err != nil {
		t.Fatal(server.err)
	}
	defer server.conn.Close()
	// Both peers' handshake deadlines have now passed. Records must still work.
	time.Sleep(handshakeTimeout + 50*time.Millisecond)
	if err := client.Send(ping{Msg: "after timeout"}); err != nil {
		t.Fatalf("client send after handshake timeout: %v", err)
	}
	var got ping
	if err := server.conn.Recv(&got); err != nil {
		t.Fatalf("server recv after handshake timeout: %v", err)
	}
	if got.Msg != "after timeout" {
		t.Fatalf("message = %q", got.Msg)
	}
}

func TestUntrustedPeerRejected(t *testing.T) {
	serverKP := testIdentity(t)
	clientKP := testIdentity(t)
	attackerKP := testIdentity(t)

	l, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    pqchan.TrustKeys(clientKP.Public()), // attacker not trusted
		Logger:   log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = pqchan.Dial(ctx, l.Addr().String(), pqchan.Options{
		Identity: attackerKP,
		Trust:    pqchan.TrustKeys(serverKP.Public()),
	})
	if err == nil {
		t.Fatal("dial with untrusted identity succeeded, want failure")
	}
	t.Logf("expected rejection: %v", err)
}

func TestTrustMismatchOnClientSide(t *testing.T) {
	serverKP := testIdentity(t)
	clientKP := testIdentity(t)
	otherKP := testIdentity(t)

	l, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    pqchan.TrustKeys(clientKP.Public()),
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Client does NOT trust the server's real identity.
	_, err = pqchan.Dial(ctx, l.Addr().String(), pqchan.Options{
		Identity: clientKP,
		Trust:    pqchan.TrustKeys(otherKP.Public()),
	})
	if err == nil {
		t.Fatal("dial to untrusted server succeeded, want failure")
	}
	t.Logf("expected rejection: %v", err)
}

func TestTOFUTrust(t *testing.T) {
	dir := t.TempDir()
	serverKP := testIdentity(t)
	clientKP := testIdentity(t)

	serverTrust, err := pqchan.TrustTOFU(dir + "/server-trust.json")
	if err != nil {
		t.Fatalf("tofu trust: %v", err)
	}
	clientTrust, err := pqchan.TrustTOFU(dir + "/client-trust.json")
	if err != nil {
		t.Fatalf("tofu trust: %v", err)
	}

	l, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    serverTrust,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := pqchan.Dial(ctx, l.Addr().String(), pqchan.Options{
		Identity: clientKP,
		Trust:    clientTrust,
	})
	if err != nil {
		t.Fatalf("dial (first-use TOFU): %v", err)
	}
	conn.Close()

	// Second connection: pins are now on disk and must still verify.
	l2, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    serverTrust,
	})
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer l2.Close()
	go func() {
		if c, err := l2.Accept(); err == nil {
			c.Close()
		}
	}()
	conn2, err := pqchan.Dial(ctx, l2.Addr().String(), pqchan.Options{
		Identity: clientKP,
		Trust:    clientTrust,
	})
	if err != nil {
		t.Fatalf("dial (TOFU reuse): %v", err)
	}
	conn2.Close()
}
