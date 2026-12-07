package hybrid_test

// Fuzz target for the responder key-share wire parser: exactly
// KeyShareSize bytes must parse, and anything that parses must survive a
// re-encode/re-parse round trip.
//
//	go test ./lib/hybrid -run '^$' -fuzz FuzzParseKeyShare -fuzztime 30s

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
)

func FuzzParseKeyShare(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		share, err := hybrid.ParseKeyShare(data)
		if err != nil {
			if len(data) == hybrid.KeyShareSize {
				t.Fatalf("ParseKeyShare rejected a %d byte input", len(data))
			}
			return
		}
		round, err := hybrid.ParseKeyShare(share.Bytes())
		if err != nil {
			t.Fatalf("re-parsing a key share this package just encoded: %v", err)
		}
		if !bytes.Equal(round.Bytes(), share.Bytes()) {
			t.Fatal("key share round trip differs")
		}
	})
}
