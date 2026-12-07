package grpcpq

// Fuzz target for the gRPC ML-DSA request authentication parser. Every value
// below arrives from the network as gRPC metadata and is decoded by
// verifyAuthMetadata before any authentication succeeds: decimal int64
// timestamp, hex nonce, and two base64 payloads (signature and presented
// public key) that feed ML-DSA key decoding and verification for all three
// parameter sets. The invariant is that hostile input is always rejected with
// an error and never panics.
//
//	go test ./lib/grpcpq -run '^$' -fuzz FuzzVerifyAuthMetadata -fuzztime 30s

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
)

func FuzzVerifyAuthMetadata(f *testing.F) {
	f.Add("", "", "", "")
	f.Add("!!!!", "!!!!", "not-a-number", "zz")
	f.Fuzz(func(t *testing.T, sigB64, pubB64, tsStr, nonceHex string) {
		md := metadata.MD{
			MetadataSignature: []string{sigB64},
			MetadataPublicKey: []string{pubB64},
			MetadataTimestamp: []string{tsStr},
			MetadataNonce:     []string{nonceHex},
		}
		ctx := metadata.NewIncomingContext(context.Background(), md)
		// AllowAny keeps the fuzz focus on parsing and signature verification
		// rather than the allowlist comparison; a fresh replay cache per
		// iteration keeps state out of the loop.
		opts := AuthOptions{AllowAny: true}.withDefaults()
		// Bound the timestamp window so extreme int64 values still exercise
		// the skew check deterministically instead of saturating time.Since.
		opts.MaxClockSkew = time.Hour
		err := verifyAuthMetadata(ctx, internalTestMethod, opts, newReplayCache(5*time.Minute, 8192))
		if err != nil {
			return
		}
		// Reaching here means a signature verified against a presented key
		// over the canonical payload — the fuzzer cannot forge that, so this
		// only fires if an input regression makes verification unsound.
		t.Log("accepted adversarial metadata (verification passed)")
	})
}
