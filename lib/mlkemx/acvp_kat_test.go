package mlkemx_test

// Known-answer tests against trimmed NIST ACVP sample vectors for ML-KEM
// (FIPS 203). See testdata/PROVENANCE.md for source, license, and the
// deliberate scope cuts (no ML-KEM-512 — Go implements only 768/1024; no
// decapsulation VAL groups — their keys are not expressible as a Go d||z
// seed).
//
// Two things are proven here:
//
//   TestACVPKeyGen  — this package's seed handling and decapsulation match
//                     NIST: a published (d, z) seed rebuilds a key pair whose
//                     public key is byte-identical to NIST's ek, and the seed
//                     round-trips.
//   TestACVPEncaps  — the FIPS 203 encapsulation primitive this package wraps
//                     (crypto/mlkem + the standard library's KAT-only
//                     crypto/mlkem/mlkemtest) reproduces NIST's
//                     (ek, m) -> (c, k) exactly. This pins the toolchain: a
//                     Go upgrade that changed ML-KEM would fail here.

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
)

type acvpKeygenEntry struct {
	Set  string `json:"set"`
	TcID int    `json:"tcId"`
	D    string `json:"d"`
	Z    string `json:"z"`
	EK   string `json:"ek"`
}

type acvpEncapsEntry struct {
	Set  string `json:"set"`
	TcID int    `json:"tcId"`
	EK   string `json:"ek"`
	M    string `json:"m"`
	C    string `json:"c"`
	K    string `json:"k"`
}

type acvpKATFile struct {
	Keygen []acvpKeygenEntry `json:"keygen"`
	Encaps []acvpEncapsEntry `json:"encaps"`
}

func loadACVPKATs(t *testing.T) acvpKATFile {
	t.Helper()
	data, err := os.ReadFile("testdata/acvp-kats.json")
	if err != nil {
		t.Fatal(err)
	}
	var kat acvpKATFile
	if err := json.Unmarshal(data, &kat); err != nil {
		t.Fatal(err)
	}
	return kat
}

func acvpHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// derandomizedEncapsulate runs the standard library's KAT-only deterministic
// encapsulation (ML-KEM.Encaps_internal from FIPS 203) for the given set.
func derandomizedEncapsulate(t *testing.T, set mlkemx.Set, ek, m []byte) (sharedKey, ciphertext []byte) {
	t.Helper()
	switch set {
	case mlkemx.Set768:
		e, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			t.Fatalf("parse ML-KEM-768 encapsulation key: %v", err)
		}
		k, c, err := mlkemtest.Encapsulate768(e, m)
		if err != nil {
			t.Fatalf("derandomized encapsulate: %v", err)
		}
		return k, c
	case mlkemx.Set1024:
		e, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			t.Fatalf("parse ML-KEM-1024 encapsulation key: %v", err)
		}
		k, c, err := mlkemtest.Encapsulate1024(e, m)
		if err != nil {
			t.Fatalf("derandomized encapsulate: %v", err)
		}
		return k, c
	default:
		t.Fatalf("unknown set %v", set)
		return nil, nil
	}
}

// skipIfNoDerandomizedEncap skips the test when crypto/mlkem/mlkemtest is
// disabled — it refuses to run in FIPS 140-only mode, where derandomized
// encapsulation is not permitted.
func skipIfNoDerandomizedEncap(t *testing.T) {
	t.Helper()
	kp, err := mlkemx.Generate(mlkemx.Set768)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(kp.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mlkemtest.Encapsulate768(ek, make([]byte, 32)); err != nil {
		if strings.Contains(err.Error(), "FIPS 140") {
			t.Skip("crypto/mlkem/mlkemtest is disabled in FIPS 140-only mode")
		}
		t.Fatal(err)
	}
}

func TestACVPKeyGen(t *testing.T) {
	skipIfNoDerandomizedEncap(t)
	kat := loadACVPKATs(t)
	if len(kat.Keygen) == 0 {
		t.Fatal("no keygen vectors loaded")
	}
	for _, v := range kat.Keygen {
		t.Run(v.Set+"/"+strconv.Itoa(v.TcID), func(t *testing.T) {
			set, err := mlkemx.ParseSet(v.Set)
			if err != nil {
				t.Fatal(err)
			}
			d, z := acvpHex(t, v.D), acvpHex(t, v.Z)
			seed := append(append([]byte{}, d...), z...) // d || z
			if len(seed) != set.SecretSize() {
				t.Fatalf("seed length %d, want %d", len(seed), set.SecretSize())
			}

			kp, err := mlkemx.NewKeyPair(set, seed)
			if err != nil {
				t.Fatalf("NewKeyPair: %v", err)
			}
			ek := acvpHex(t, v.EK)
			if !bytes.Equal(kp.Public().Bytes(), ek) {
				t.Error("derived encapsulation key does not match the NIST vector")
			}
			if !bytes.Equal(kp.Seed(), seed) {
				t.Error("seed did not round-trip")
			}

			// Decapsulation consistency: derandomized-encapsulate to the
			// vector's public key, then decapsulate through this package.
			m := sha256.Sum256([]byte("mlkemx-acvp-kat/" + v.Set + "/" + strconv.Itoa(v.TcID)))
			k, c := derandomizedEncapsulate(t, set, ek, m[:])
			got, err := kp.Decapsulate(c)
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(got, k) {
				t.Error("decapsulated shared key does not match")
			}
		})
	}
}

func TestACVPEncaps(t *testing.T) {
	skipIfNoDerandomizedEncap(t)
	kat := loadACVPKATs(t)
	if len(kat.Encaps) == 0 {
		t.Fatal("no encaps vectors loaded")
	}
	for _, v := range kat.Encaps {
		t.Run(v.Set+"/"+strconv.Itoa(v.TcID), func(t *testing.T) {
			set, err := mlkemx.ParseSet(v.Set)
			if err != nil {
				t.Fatal(err)
			}
			ek, m := acvpHex(t, v.EK), acvpHex(t, v.M)
			if len(ek) != set.PublicSize() {
				t.Errorf("encapsulation key length %d, want %d", len(ek), set.PublicSize())
			}
			if len(m) != 32 {
				t.Errorf("randomness length %d, want 32", len(m))
			}

			k, c := derandomizedEncapsulate(t, set, ek, m)
			if want := acvpHex(t, v.K); !bytes.Equal(k, want) {
				t.Error("shared key does not match the NIST vector")
			}
			if want := acvpHex(t, v.C); !bytes.Equal(c, want) {
				t.Error("ciphertext does not match the NIST vector")
			}
			if len(c) != set.CiphertextSize() {
				t.Errorf("ciphertext length %d, want %d", len(c), set.CiphertextSize())
			}
		})
	}
}
