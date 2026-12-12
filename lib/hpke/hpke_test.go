package hpke

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func TestZeroValueContextsReturnErrors(t *testing.T) {
	for _, snd := range []*Sender{nil, {}} {
		if _, err := snd.Seal(nil, nil); err == nil {
			t.Error("zero sender Seal succeeded")
		}
		if _, err := snd.Export("ctx", 32); err == nil {
			t.Error("zero sender Export succeeded")
		}
	}
	for _, r := range []*Recipient{nil, {}} {
		if _, err := r.Open(nil, nil); err == nil {
			t.Error("zero recipient Open succeeded")
		}
		if _, err := r.Export("ctx", 32); err == nil {
			t.Error("zero recipient Export succeeded")
		}
	}
}

func TestParseSuite(t *testing.T) {
	cases := []struct {
		in   string
		want Suite
	}{
		{"", Default},
		{"default", Default},
		{"XWing", Default},
		{"x-wing", Default},
		{"MLKEM768-X25519", Default},
		{"mlkem768", MLKEM768},
		{"ML-KEM-768", MLKEM768},
		{"768", MLKEM768},
		{"kyber768", MLKEM768},
		{"mlkem1024", MLKEM1024},
		{"1024", MLKEM1024},
		{"mlkem768-p256", MLKEM768P256},
		{"mlkem1024-p384", MLKEM1024P384},
		{"x25519", X25519},
		{"classical", X25519},
	}
	for _, tc := range cases {
		got, err := ParseSuite(tc.in)
		if err != nil {
			t.Fatalf("ParseSuite(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseSuite(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"nonsense", "ml-kem-512", "512", "dhkem-p256"} {
		if _, err := ParseSuite(bad); err == nil {
			t.Errorf("ParseSuite(%q): expected error", bad)
		} else if !strings.Contains(err.Error(), "unknown suite") {
			t.Errorf("ParseSuite(%q): error = %v, want unknown-suite error", bad, err)
		}
	}
}

func TestSuitePostQuantum(t *testing.T) {
	pq := []Suite{Default, MLKEM768, MLKEM1024, MLKEM768P256, MLKEM1024P384}
	for _, s := range pq {
		if !s.PostQuantum() {
			t.Errorf("suite %s: PostQuantum() = false, want true", s.Name)
		}
	}
	if X25519.PostQuantum() {
		t.Error("X25519: PostQuantum() = true, want false (classical baseline)")
	}
}

func TestSuiteStringAndResolution(t *testing.T) {
	if got, want := Default.String(), "MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM"; got != want {
		t.Errorf("Default.String() = %q, want %q", got, want)
	}
	if got, want := X25519.String(), "X25519 + HKDF-SHA256 + AES-256-GCM"; got != want {
		t.Errorf("X25519.String() = %q, want %q", got, want)
	}
	for _, s := range Suites() {
		if _, err := s.KEM(); err != nil {
			t.Errorf("suite %s: KEM(): %v", s.Name, err)
		}
		if _, err := s.KDF(); err != nil {
			t.Errorf("suite %s: KDF(): %v", s.Name, err)
		}
		if _, err := s.AEAD(); err != nil {
			t.Errorf("suite %s: AEAD(): %v", s.Name, err)
		}
	}
	// Unknown component IDs must fail at resolution, not at construction.
	bad := Suite{Name: "bad", KemID: 0x9999, KDFID: KDFHKDFSHA256, AEADID: AEADAES256GCM}
	if _, err := bad.KEM(); err == nil {
		t.Error("unknown KEM ID: expected error")
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	for _, s := range Suites() {
		t.Run(s.Name, func(t *testing.T) {
			kp, err := GenerateKey(s)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			info := []byte("unit-test/v1")
			plaintext := []byte("attack at dawn; the deadline is January 2027")

			blob, err := Seal(s, kp.Public(), info, plaintext)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			got, err := Open(s, kp.Private(), info, blob)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("Open returned %q, want %q", got, plaintext)
			}

			// Wrong info binding must fail.
			if _, err := Open(s, kp.Private(), []byte("other-protocol"), blob); err == nil {
				t.Error("Open with wrong info: expected error")
			}
			// Tampered ciphertext must fail.
			tampered := append([]byte(nil), blob...)
			tampered[len(tampered)-1] ^= 0x01
			if _, err := Open(s, kp.Private(), info, tampered); err == nil {
				t.Error("Open with tampered blob: expected error")
			}
			// Empty plaintext and empty info are legal.
			empty, err := Seal(s, kp.Public(), nil, nil)
			if err != nil {
				t.Fatalf("Seal empty: %v", err)
			}
			if _, err := Open(s, kp.Private(), nil, empty); err != nil {
				t.Fatalf("Open empty: %v", err)
			}
		})
	}
}

func TestSenderRecipientSession(t *testing.T) {
	s := Default
	kp, err := GenerateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("session/v1")

	enc, snd, err := NewSender(s, kp.Public(), info)
	if err != nil {
		t.Fatal(err)
	}
	rcv, err := NewRecipient(s, kp.Private(), enc, info)
	if err != nil {
		t.Fatal(err)
	}

	aad := []byte("record-header")
	msgs := []string{"first", "second", "third"}
	for i, m := range msgs {
		ct, err := snd.Seal(aad, []byte(m))
		if err != nil {
			t.Fatalf("Seal %d: %v", i, err)
		}
		pt, err := rcv.Open(aad, ct)
		if err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
		if string(pt) != m {
			t.Errorf("Open %d = %q, want %q", i, pt, m)
		}
	}

	// Wrong AAD must fail.
	ct, err := snd.Seal(aad, []byte("fourth"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rcv.Open([]byte("wrong-aad"), ct); err == nil {
		t.Error("Open with wrong AAD: expected error")
	}
	// The failed Open must not consume the record; the right AAD still works.
	pt, err := rcv.Open(aad, ct)
	if err != nil {
		t.Fatalf("Open after failed Open: %v", err)
	}
	if string(pt) != "fourth" {
		t.Errorf("Open = %q, want %q", pt, "fourth")
	}

	// Exports agree on both sides and are bound to the context.
	e1, err := snd.Export("key-confirmation", 32)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := rcv.Export("key-confirmation", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e1, e2) {
		t.Error("exporter secrets differ between sender and recipient")
	}
	e3, err := snd.Export("other-context", 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(e1, e3) {
		t.Error("exporter ignored context binding")
	}
	if _, err := snd.Export("too-long", 0x10000); err == nil {
		t.Error("Export with length > 65535: expected error")
	}
}

func TestExportOnlyAEADRejectsRecords(t *testing.T) {
	s := Suite{Name: "export-only", KemID: KEMXWing, KDFID: KDFHKDFSHA256, AEADID: AEADExportOnly}
	kp, err := GenerateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	enc, snd, err := NewSender(s, kp.Public(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snd.Seal(nil, []byte("x")); err == nil {
		t.Error("Seal with export-only AEAD: expected error")
	}
	rcv, err := NewRecipient(s, kp.Private(), enc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rcv.Open(nil, []byte("x")); err == nil {
		t.Error("Open with export-only AEAD: expected error")
	}
	// Export still works with export-only AEAD (that is its purpose).
	e, err := snd.Export("ctx", 16)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := rcv.Export("ctx", 16)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e, e2) {
		t.Error("export-only: exporter secrets differ")
	}
}

func TestKeySuiteMismatch(t *testing.T) {
	kp, err := GenerateKey(MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(X25519, kp.Public(), nil, []byte("x")); !errors.Is(err, err) || err == nil {
		t.Errorf("Seal with mismatched suite: expected error, got %v", err)
	} else if !strings.Contains(err.Error(), "does not match suite") {
		t.Errorf("Seal mismatch error = %v, want suite-mismatch wording", err)
	}
	if _, err := Open(Default, kp.Private(), nil, make([]byte, 64)); err == nil {
		t.Error("Open with mismatched suite: expected error")
	}
	if _, _, err := NewSender(Default, kp.Public(), nil); err == nil {
		t.Error("NewSender with mismatched suite: expected error")
	}
	if _, err := NewRecipient(Default, kp.Private(), make([]byte, 48), nil); err == nil {
		t.Error("NewRecipient with mismatched suite: expected error")
	}
}

func TestNilKeysRejected(t *testing.T) {
	s := Default
	if _, err := Seal(s, PublicKey{}, nil, nil); err == nil {
		t.Error("Seal nil public key: expected error")
	}
	if _, err := Open(s, PrivateKey{}, nil, nil); err == nil {
		t.Error("Open nil private key: expected error")
	}
	if _, _, err := NewSender(s, PublicKey{}, nil); err == nil {
		t.Error("NewSender nil public key: expected error")
	}
	if _, err := NewRecipient(s, PrivateKey{}, nil, nil); err == nil {
		t.Error("NewRecipient nil private key: expected error")
	}
	if _, err := (PublicKey{}).MarshalPEM(); err == nil {
		t.Error("MarshalPEM nil: expected error")
	}
	if _, err := (PrivateKey{}).Bytes(); err == nil {
		t.Error("Bytes nil private: expected error")
	}
	if _, err := (PrivateKey{}).MarshalPrivatePEM(); err == nil {
		t.Error("MarshalPrivatePEM nil: expected error")
	}
}

func TestPEMRoundTrip(t *testing.T) {
	for _, s := range Suites() {
		t.Run(s.Name, func(t *testing.T) {
			kp, err := GenerateKey(s)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pubPEM, err := kp.Public().MarshalPEM()
			if err != nil {
				t.Fatalf("MarshalPEM: %v", err)
			}
			pub, err := LoadPublicPEM(pubPEM)
			if err != nil {
				t.Fatalf("LoadPublicPEM: %v", err)
			}
			if !bytes.Equal(pub.Bytes(), kp.Public().Bytes()) {
				t.Error("public key PEM round-trip mismatch")
			}

			privPEM, err := kp.Private().MarshalPrivatePEM()
			if err != nil {
				t.Fatalf("MarshalPrivatePEM: %v", err)
			}
			sk, err := LoadPrivatePEM(privPEM)
			if err != nil {
				t.Fatalf("LoadPrivatePEM: %v", err)
			}
			// Round-trip Seal/Open through the reloaded keys.
			blob, err := Seal(s, pub, []byte("pem"), []byte("payload"))
			if err != nil {
				t.Fatalf("Seal via PEM keys: %v", err)
			}
			pt, err := Open(s, sk, []byte("pem"), blob)
			if err != nil {
				t.Fatalf("Open via PEM keys: %v", err)
			}
			if string(pt) != "payload" {
				t.Errorf("Open = %q, want %q", pt, "payload")
			}
		})
	}
}

func TestLoadPEMRejectsForeignBlocks(t *testing.T) {
	if _, err := LoadPublicPEM([]byte("not pem at all")); err == nil {
		t.Error("LoadPublicPEM garbage: expected error")
	}
	// A valid PEM with the wrong type must be rejected, not misparsed.
	foreign := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if _, err := LoadPublicPEM([]byte(foreign)); err == nil {
		t.Error("LoadPublicPEM foreign type: expected error")
	}
	if _, err := LoadPrivatePEM([]byte(foreign)); err == nil {
		t.Error("LoadPrivatePEM foreign type: expected error")
	}
}

func TestGenerateKeyDeterminismNotRequired(t *testing.T) {
	// Keys are random; two generations must differ (sanity on randomness plumbing).
	a, err := GenerateKey(Default)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKey(Default)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Public().Bytes(), b.Public().Bytes()) {
		t.Error("two generated key pairs share a public key — randomness not wired")
	}
	if _, err := rand.Read(make([]byte, 0)); err != nil {
		t.Fatal(err)
	}
}
