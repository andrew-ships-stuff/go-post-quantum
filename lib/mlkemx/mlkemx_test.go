package mlkemx_test

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
)

func TestKeyPairRoundTrip(t *testing.T) {
	for _, set := range []mlkemx.Set{mlkemx.Set768, mlkemx.Set1024} {
		kp, err := mlkemx.Generate(set)
		if err != nil {
			t.Fatalf("%s: generate: %v", set, err)
		}
		sharedKey, ciphertext := kp.Encapsulate()
		if len(sharedKey) != set.SharedKeySize() {
			t.Errorf("%s: shared key size %d, want %d", set, len(sharedKey), set.SharedKeySize())
		}
		if len(ciphertext) != set.CiphertextSize() {
			t.Errorf("%s: ciphertext size %d, want %d", set, len(ciphertext), set.CiphertextSize())
		}
		recovered, err := kp.Decapsulate(ciphertext)
		if err != nil {
			t.Fatalf("%s: decapsulate: %v", set, err)
		}
		if !bytes.Equal(sharedKey, recovered) {
			t.Errorf("%s: shared keys differ", set)
		}
	}
}

func TestPEMRoundTrip(t *testing.T) {
	kp, err := mlkemx.Generate(mlkemx.Set768)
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

	loaded, err := mlkemx.LoadPrivatePEM(privPEM)
	if err != nil {
		t.Fatalf("load private: %v", err)
	}
	if loaded.Set != kp.Set {
		t.Errorf("set mismatch: %s vs %s", loaded.Set, kp.Set)
	}
	if !bytes.Equal(loaded.Public().Bytes(), kp.Public().Bytes()) {
		t.Error("public keys differ after round trip")
	}

	pub, err := mlkemx.LoadPublicPEM(pubPEM)
	if err != nil {
		t.Fatalf("load public: %v", err)
	}
	sharedKey, ciphertext := pub.Encapsulate()
	recovered, err := loaded.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedKey, recovered) {
		t.Error("cross-PEM encapsulation failed")
	}
}

func TestParseSet(t *testing.T) {
	cases := map[string]mlkemx.Set{
		"768":         mlkemx.Set768,
		"ML-KEM-768":  mlkemx.Set768,
		"kyber768":    mlkemx.Set768,
		"1024":        mlkemx.Set1024,
		"ml-kem-1024": mlkemx.Set1024,
	}
	for in, want := range cases {
		got, err := mlkemx.ParseSet(in)
		if err != nil || got != want {
			t.Errorf("ParseSet(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := mlkemx.ParseSet("bogus"); err == nil {
		t.Error("ParseSet(bogus) succeeded, want error")
	}
}

func TestSizes(t *testing.T) {
	if mlkemx.Set768.PublicSize() != 1184 || mlkemx.Set768.CiphertextSize() != 1088 {
		t.Errorf("unexpected ML-KEM-768 sizes: %d/%d", mlkemx.Set768.PublicSize(), mlkemx.Set768.CiphertextSize())
	}
	if mlkemx.Set1024.PublicSize() != 1568 || mlkemx.Set1024.CiphertextSize() != 1568 {
		t.Errorf("unexpected ML-KEM-1024 sizes: %d/%d", mlkemx.Set1024.PublicSize(), mlkemx.Set1024.CiphertextSize())
	}
	if mlkemx.DefaultSet != mlkemx.Set768 {
		t.Error("default set should be ML-KEM-768")
	}
}
