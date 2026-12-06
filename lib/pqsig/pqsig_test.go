package pqsig_test

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	for _, name := range []string{"44", "65", "87"} {
		set, err := pqsig.ParseSet(name)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := pqsig.Generate(set)
		if err != nil {
			t.Fatalf("%s: generate: %v", name, err)
		}
		msg := []byte("post-quantum message for ML-DSA-" + name)
		sig, err := kp.Sign(msg, "test-context")
		if err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		if len(sig) != set.SignatureSize() {
			t.Errorf("%s: signature size %d, want %d", name, len(sig), set.SignatureSize())
		}
		if err := kp.Public().Verify(msg, sig, "test-context"); err != nil {
			t.Errorf("%s: verify: %v", name, err)
		}
		// Wrong context must fail (context binding).
		if err := kp.Public().Verify(msg, sig, "other-context"); err == nil {
			t.Errorf("%s: verification succeeded with wrong context", name)
		}
		// Tampered message must fail.
		bad := append([]byte(nil), msg...)
		bad[0] ^= 1
		if err := kp.Public().Verify(bad, sig, "test-context"); err == nil {
			t.Errorf("%s: verification succeeded on tampered message", name)
		}
	}
}

func TestSeedRoundTrip(t *testing.T) {
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	restored, err := pqsig.NewKeyPairFromSeed(kp.Params, kp.Seed())
	if err != nil {
		t.Fatalf("restore from seed: %v", err)
	}
	if !bytes.Equal(restored.Public().Bytes(), kp.Public().Bytes()) {
		t.Error("public keys differ after seed round trip")
	}
}

func TestPEMRoundTrip(t *testing.T) {
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := kp.MarshalPrivatePEM()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := kp.MarshalPublicPEM()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM2, err := kp.Public().MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pubPEM, pubPEM2) {
		t.Error("public PEM differs between KeyPair and PublicKey marshaling")
	}

	loaded, err := pqsig.LoadPrivatePEM(privPEM)
	if err != nil {
		t.Fatalf("load private: %v", err)
	}
	sig, err := loaded.Sign([]byte("hi"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqsig.LoadPublicPEM(pubPEM)
	if err != nil {
		t.Fatalf("load public: %v", err)
	}
	if err := pub.Verify([]byte("hi"), sig, "ctx"); err != nil {
		t.Errorf("verify across PEM round trip: %v", err)
	}
	if pub.Fingerprint() != loaded.Public().Fingerprint() {
		t.Error("fingerprint mismatch across PEM round trip")
	}
}
