// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package pqsig_test

import (
	"fmt"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

// ExampleKeyPair_Sign shows context-bound signing: the context string is
// mixed into the signature, so a signature produced for one protocol never
// verifies under another.
func ExampleKeyPair_Sign() {
	kp, err := pqsig.Generate(pqsig.DefaultSet()) // ML-DSA-65
	if err != nil {
		panic(err)
	}
	message := []byte("post-quantum hello")
	signature, err := kp.Sign(message, "my-protocol/v1")
	if err != nil {
		panic(err)
	}
	fmt.Println("verify:", kp.Public().Verify(message, signature, "my-protocol/v1") == nil)
	fmt.Println("wrong context:", kp.Public().Verify(message, signature, "other-protocol/v1") == nil)
	// Output:
	// verify: true
	// wrong context: false
}

// ExampleParseSet shows friendly parameter-set names — including the legacy
// Dilithium names — and the signature sizes that matter for bandwidth
// planning.
func ExampleParseSet() {
	for _, name := range []string{"44", "mldsa65", "dilithium5"} {
		set, err := pqsig.ParseSet(name)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s -> %s (signature %d B)\n", name, set, set.SignatureSize())
	}
	// Output:
	// 44 -> ML-DSA-44 (signature 2420 B)
	// mldsa65 -> ML-DSA-65 (signature 3309 B)
	// dilithium5 -> ML-DSA-87 (signature 4627 B)
}

// ExampleLoadPublicPEM shows public-key persistence and fingerprinting: the
// fingerprint is the stable "sha256:aa:bb:..." identity used for trust
// allowlists and logs.
func ExampleLoadPublicPEM() {
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}
	pubPEM, err := kp.MarshalPublicPEM()
	if err != nil {
		panic(err)
	}
	pub, err := pqsig.LoadPublicPEM(pubPEM)
	if err != nil {
		panic(err)
	}
	fmt.Println("fingerprint matches:", pub.Fingerprint() == kp.Public().Fingerprint())
	// Output:
	// fingerprint matches: true
}
