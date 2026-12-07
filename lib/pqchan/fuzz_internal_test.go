package pqchan

// Fuzz targets for the security-critical wire parsers. These exercise the
// code paths a malicious peer can drive before any authentication happens:
// the length-delimited handshake reader, the hello1/hello2 parsers (which
// decode attacker-chosen ML-DSA identities and hybrid key material), and the
// AEAD record reader. Run them with:
//
//	go test ./lib/pqchan -run '^$' -fuzz FuzzParseHello -fuzztime 30s
//
// or: make fuzz FUZZTIME=30s PKGS=./lib/pqchan
//
// The seed corpus in testdata/fuzz/ keeps each parser exercised on every
// plain `go test` run, and any crash the fuzzer finds is minimized into a
// regression file there automatically. `make fuzz` runs every target; CI
// smoke-runs them on each PR (ci.yml) and drives them nightly (fuzz.yml).

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
)

// FuzzReadMessage feeds arbitrary bytes to the length-delimited handshake
// reader. Invariant: whatever it accepts, the payload never exceeds
// maxHandshakeBytes (the allocation bound that keeps a hostile length prefix
// from exhausting memory).
func FuzzReadMessage(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x00, 0x10, 'P', 'Q', 'C', 'H'})
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := readMessage(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(payload) > maxHandshakeBytes {
			t.Fatalf("readMessage accepted a %d byte payload (limit %d)", len(payload), maxHandshakeBytes)
		}
	})
}

// FuzzParseHello feeds arbitrary bytes to the hello parser with the length
// adjusted to exactly what the declared signature set requires, so iterations
// reach the deep parse: hostile ML-DSA identity decoding, hybrid key-share
// extraction, and (on success) ML-DSA signature verification. Invariants:
//
//   - the transcript split is exact (body || sigma == payload),
//   - the parsed identity re-encodes to the bytes that were on the wire,
//   - signature verification of hostile material never panics.
func FuzzParseHello(f *testing.F) {
	f.Add([]byte("PQCH"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Exercise both roles for every input: the client parser expects a
		// different fixed layout than the server parser.
		for _, isServer := range []bool{false, true} {
			checkHello(t, data, isServer)
		}
	})
}

func checkHello(t *testing.T, data []byte, isServer bool) {
	t.Helper()
	// Resize data to the exact wire length the hello parser demands for the
	// signature set it declares, so random mutations get past the length gate
	// and explore the byte-level parsers. Inputs too short for even the magic
	// check pass through untouched (they exercise the early rejection paths).
	if len(data) >= 6 {
		if set, err := paramsFromByte(data[5]); err == nil {
			fixed := 4 + 1 + 1 + 32 + 32 + hybrid.MLKEM768PublicSize // h1 through mlkem pub
			if isServer {
				fixed = 4 + 1 + 1 + 32 + hybrid.MLKEM768CiphertextSize // h2 through kem ct
			}
			minLen := fixed + set.PublicKeySize() + set.SignatureSize()
			if len(data) < minLen {
				data = append(append([]byte{}, data...), make([]byte, minLen-len(data))...)
			} else {
				data = data[:minLen]
			}
		}
	}

	h, err := parseHello(data, isServer)
	if err != nil {
		return
	}
	if len(h.body)+len(h.sigma) != len(h.payload) || !bytes.Equal(h.payload, data) {
		t.Fatalf("transcript split inconsistent: body %d + sigma %d != payload %d", len(h.body), len(h.sigma), len(h.payload))
	}
	if got := h.identity.Bytes(); !bytes.Equal(got, data[len(data)-len(h.sigma)-len(got):len(data)-len(h.sigma)]) {
		t.Fatal("parsed identity does not re-encode to the wire bytes")
	}
	// Hostile identities and signatures must be rejected, never panic.
	_ = h.identity.Verify(h.body, h.sigma, helloContext)
}

// FuzzReadRecord feeds arbitrary bytes to the AEAD record reader with a fixed
// key and sequence number. Invariant: any record the reader authenticates
// carries at most maxPlaintext bytes of plaintext (the DoS bound that keeps a
// hostile ctLen from forcing large allocations beyond the configured limit).
func FuzzReadRecord(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		aead, err := newAEAD(bytes.Repeat([]byte{0xAB}, 32))
		if err != nil {
			t.Fatalf("newAEAD: %v", err)
		}
		const maxPlain = 64 * 1024
		_, plaintext, err := readRecord(bytes.NewReader(data), aead, 0, maxPlain)
		if err != nil {
			return
		}
		if len(plaintext) > maxPlain {
			t.Fatalf("readRecord returned %d bytes of plaintext (limit %d)", len(plaintext), maxPlain)
		}
	})
}
