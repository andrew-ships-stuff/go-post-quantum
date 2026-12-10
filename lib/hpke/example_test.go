// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package hpke_test

import (
	"bytes"
	"fmt"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hpke"
)

// ExampleSeal shows the one-shot flow: a sender with only the recipient's
// public encapsulation key seals a message; the recipient opens it with the
// matching private key. The info binding must match on both sides.
func ExampleSeal() {
	kp, err := hpke.GenerateKey(hpke.Default) // X-Wing: MLKEM768-X25519
	if err != nil {
		panic(err)
	}
	info := []byte("my-protocol/v1")
	blob, err := hpke.Seal(hpke.Default, kp.Public(), info, []byte("hello, quantum era"))
	if err != nil {
		panic(err)
	}
	plaintext, err := hpke.Open(hpke.Default, kp.Private(), info, blob)
	if err != nil {
		panic(err)
	}
	fmt.Printf("recovered: %q (blob %d bytes)\n", plaintext, len(blob))
	// Output:
	// recovered: "hello, quantum era" (blob 1154 bytes)
}

// ExampleNewSender shows a stateful session: the encapsulated key is
// transported once, then records are sealed and opened in order under a
// sequence-numbered AEAD, with optional per-record AAD.
func ExampleNewSender() {
	kp, err := hpke.GenerateKey(hpke.MLKEM768)
	if err != nil {
		panic(err)
	}
	info := []byte("session/v1")
	enc, snd, err := hpke.NewSender(hpke.MLKEM768, kp.Public(), info)
	if err != nil {
		panic(err)
	}
	rcv, err := hpke.NewRecipient(hpke.MLKEM768, kp.Private(), enc, info)
	if err != nil {
		panic(err)
	}
	ct, err := snd.Seal([]byte("header"), []byte("record one"))
	if err != nil {
		panic(err)
	}
	pt, err := rcv.Open([]byte("header"), ct)
	if err != nil {
		panic(err)
	}
	fmt.Printf("record: %q\n", pt)

	secret1, err := snd.Export("key-confirmation", 32)
	if err != nil {
		panic(err)
	}
	secret2, err := rcv.Export("key-confirmation", 32)
	if err != nil {
		panic(err)
	}
	fmt.Println("exporter agrees:", bytes.Equal(secret1, secret2))
	// Output:
	// record: "record one"
	// exporter agrees: true
}

// ExampleParseSuite shows friendly suite names and which presets include a
// post-quantum KEM. The X25519 suite is a classical baseline, not PQ.
func ExampleParseSuite() {
	for _, name := range []string{"xwing", "mlkem768", "x25519"} {
		suite, err := hpke.ParseSuite(name)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%-8s -> %s (PQ: %t)\n", name, suite, suite.PostQuantum())
	}
	// Output:
	// xwing    -> MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM (PQ: true)
	// mlkem768 -> ML-KEM-768 + HKDF-SHA256 + AES-256-GCM (PQ: true)
	// x25519   -> X25519 + HKDF-SHA256 + AES-256-GCM (PQ: false)
}
