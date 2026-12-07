package pqsig_test

// Fuzz target for ML-DSA public-key decoding — the deepest parser behind
// pqchan handshake identities and grpcpq request authentication, and the one
// place raw attacker bytes become key material. Any encoded key that decodes
// must re-encode byte-identically and re-parse, for every parameter set.
//
//	go test ./lib/pqsig -run '^$' -fuzz FuzzNewPublicKey -fuzztime 30s

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func FuzzNewPublicKey(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{"44", "65", "87"} {
			set, err := pqsig.ParseSet(name)
			if err != nil {
				t.Fatalf("ParseSet(%q): %v", name, err)
			}
			pk, err := pqsig.NewPublicKey(set, data)
			if err != nil {
				continue
			}
			encoded := pk.Bytes()
			if len(encoded) != set.PublicKeySize() {
				t.Fatalf("%s: decoded key re-encodes to %d bytes, want %d", name, len(encoded), set.PublicKeySize())
			}
			round, err := pqsig.NewPublicKey(set, encoded)
			if err != nil {
				t.Fatalf("%s: re-parsing a key this package just produced: %v", name, err)
			}
			if !bytes.Equal(round.Bytes(), encoded) {
				t.Fatalf("%s: round-trip re-encoding differs", name)
			}
		}
	})
}
