// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package hybrid_test

import (
	"bytes"
	"crypto/rand"
	"fmt"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
)

// ExampleNewInitiator walks this package's X25519 + ML-KEM construction with
// every byte visible. Its serialization differs from TLS 1.3: the initiator posts
// its hybrid public key, the responder encapsulates to the ML-KEM half and
// answers with an ephemeral X25519 key plus ciphertext, both sides end up
// with the same 64-byte secret, and HKDF expands it into direction-separated
// AES-256-GCM channel keys.
func ExampleNewInitiator() {
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		panic(err)
	}
	pub := initiator.Public() // this package's public key, not a TLS KeyShare

	share, serverSecret, err := hybrid.NewResponder().Handle(pub)
	if err != nil {
		panic(err)
	}
	clientSecret, err := initiator.Finish(share)
	if err != nil {
		panic(err)
	}
	fmt.Println("hybrid secrets match:", bytes.Equal(serverSecret, clientSecret))
	fmt.Println("secret size:", len(clientSecret), "bytes")

	c2s, s2c, err := hybrid.DeriveChannelKeys(clientSecret, "my-protocol/v1")
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, c2s.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	sealed := c2s.Seal(nil, nonce, []byte("hello pq"), nil)
	opened, err := c2s.Open(nil, nonce, sealed, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println("channel round trip:", string(opened))
	_ = s2c // the server-to-client AEAD is a separate, direction-specific key
	// Output:
	// hybrid secrets match: true
	// secret size: 64 bytes
	// channel round trip: hello pq
}

// ExampleParseKeyShare shows the responder key share wire format: a 1120-byte
// value (32-byte ephemeral X25519 public key + 1088-byte ML-KEM ciphertext).
func ExampleParseKeyShare() {
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		panic(err)
	}
	share, _, err := hybrid.NewResponder().Handle(initiator.Public())
	if err != nil {
		panic(err)
	}
	parsed, err := hybrid.ParseKeyShare(share.Bytes())
	if err != nil {
		panic(err)
	}
	fmt.Println("key share size:", len(parsed.Bytes()), "bytes")
	fmt.Println("round trip:", bytes.Equal(parsed.Ciphertext, share.Ciphertext))
	// Output:
	// key share size: 1120 bytes
	// round trip: true
}
