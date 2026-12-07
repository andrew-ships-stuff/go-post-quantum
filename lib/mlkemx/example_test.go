// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package mlkemx_test

import (
	"bytes"
	"fmt"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
)

// ExampleGenerate shows the core KEM flow: the receiver generates a key
// pair, the sender encapsulates a shared secret to the public key, and the
// receiver decapsulates the ciphertext to recover the same secret. Feed the
// shared secret to HKDF + AES-256-GCM to protect traffic.
func ExampleGenerate() {
	recv, err := mlkemx.Generate(mlkemx.Set768)
	if err != nil {
		panic(err)
	}
	sharedKey, ciphertext := recv.Public().Encapsulate()
	recovered, err := recv.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println("shared secret recovered:", bytes.Equal(sharedKey, recovered))
	// Output:
	// shared secret recovered: true
}

// ExampleParseSet shows friendly parameter-set names — including the legacy
// Kyber draft names — and the wire sizes they imply.
func ExampleParseSet() {
	for _, name := range []string{"768", "ml-kem-1024", "kyber768"} {
		set, err := mlkemx.ParseSet(name)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s -> %s (public %d B, ciphertext %d B)\n",
			name, set, set.PublicSize(), set.CiphertextSize())
	}
	// Output:
	// 768 -> ML-KEM-768 (public 1184 B, ciphertext 1088 B)
	// ml-kem-1024 -> ML-KEM-1024 (public 1568 B, ciphertext 1568 B)
	// kyber768 -> ML-KEM-768 (public 1184 B, ciphertext 1088 B)
}

// ExampleLoadPrivatePEM shows PEM persistence: the private key is its 64-byte
// "d || z" seed, and loading it back reproduces the identical key pair.
func ExampleLoadPrivatePEM() {
	kp, err := mlkemx.Generate(mlkemx.DefaultSet)
	if err != nil {
		panic(err)
	}
	privPEM, err := kp.MarshalPrivatePEM()
	if err != nil {
		panic(err)
	}
	restored, err := mlkemx.LoadPrivatePEM(privPEM)
	if err != nil {
		panic(err)
	}
	fmt.Println("seed preserved:", bytes.Equal(restored.Seed(), kp.Seed()))
	fmt.Println("public keys match:", bytes.Equal(restored.Public().Bytes(), kp.Public().Bytes()))
	// Output:
	// seed preserved: true
	// public keys match: true
}
