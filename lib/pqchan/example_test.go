// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package pqchan_test

import (
	"context"
	"fmt"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

// ExampleDial runs a full mutually authenticated pqchan session in one
// process: a server with an ML-DSA identity accepts a client whose public key
// is on the server's allowlist, and the two exchange JSON records over an
// AES-256-GCM channel with a hybrid ML-KEM+X25519 handshake. The client also
// verifies the server's identity fingerprint after the handshake.
func ExampleDial() {
	serverKP, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}
	clientKP, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}

	listener, err := pqchan.Listen("127.0.0.1:0", pqchan.Options{
		Identity: serverKP,
		Trust:    pqchan.TrustKeys(clientKP.Public()), // explicit allowlist
	})
	if err != nil {
		panic(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept() // performs the pqchan handshake
		if err != nil {
			return
		}
		defer conn.Close()
		var task taskMsg
		if err := conn.Recv(&task); err != nil {
			return
		}
		_ = conn.Send(resultMsg{ID: task.ID, Payload: "shipped: " + task.Payload})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pqchan.Dial(ctx, listener.Addr().String(), pqchan.Options{
		Identity: clientKP,
		Trust:    pqchan.TrustKeys(serverKP.Public()),
	})
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	if err := conn.Send(taskMsg{ID: 42, Payload: "invoice-42"}); err != nil {
		panic(err)
	}
	var result resultMsg
	if err := conn.Recv(&result); err != nil {
		panic(err)
	}
	fmt.Printf("%d: %s\n", result.ID, result.Payload)
	fmt.Println("server identity verified:",
		conn.RemoteIdentity().Fingerprint() == serverKP.Public().Fingerprint())
	// Output:
	// 42: shipped: invoice-42
	// server identity verified: true
}

// ExampleTrustKeys shows the recommended trust model: an explicit allowlist
// of peer public keys. Unlisted identities are rejected — no TOFU surprises.
func ExampleTrustKeys() {
	listed, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}
	stranger, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}
	trust := pqchan.TrustKeys(listed.Public())
	fmt.Println("listed peer accepted:", trust.Verify(listed.Public()) == nil)
	fmt.Println("unlisted peer accepted:", trust.Verify(stranger.Public()) == nil)
	// Output:
	// listed peer accepted: true
	// unlisted peer accepted: false
}

type taskMsg struct {
	ID      int    `json:"id"`
	Payload string `json:"payload"`
}

type resultMsg struct {
	ID      int    `json:"id"`
	Payload string `json:"payload"`
}
