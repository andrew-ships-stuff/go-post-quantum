package pqsig_test

// Known-answer tests against trimmed NIST ACVP sample vectors for ML-DSA
// (FIPS 204) signature verification. See testdata/PROVENANCE.md for source,
// license, and scope.
//
// The vectors contain public material only (verification keys, messages,
// contexts, signatures). They come from the ACVP sigVer groups with
// preHash=pure and signatureInterface=external — plain FIPS 204 ML-DSA over a
// message, bound to an explicit context string. The HashML-DSA (pre-hash)
// groups are deliberately excluded because Go's crypto/mldsa implements
// standard message verification only (and RFC 9881 bars HashML-DSA from PKIX,
// which this repo targets).
//
// TestACVPSigVer proves this package's NewPublicKey + Verify agree with NIST's
// expected verdict in both directions: the expected-pass vectors verify, and
// the expected-fail (tampered) vectors are rejected.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

type acvpSigVerEntry struct {
	Set       string `json:"set"`
	TcID      int    `json:"tcId"`
	PK        string `json:"pk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
	Passed    bool   `json:"passed"`
}

type acvpSigVerFile struct {
	SigVer []acvpSigVerEntry `json:"sigVer"`
}

func acvpHex(t *testing.T, field, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad %s hex: %v", field, err)
	}
	return b
}

func TestACVPSigVer(t *testing.T) {
	data, err := os.ReadFile("testdata/acvp-sigver.json")
	if err != nil {
		t.Fatal(err)
	}
	var kat acvpSigVerFile
	if err := json.Unmarshal(data, &kat); err != nil {
		t.Fatal(err)
	}
	if len(kat.SigVer) == 0 {
		t.Fatal("no sigVer vectors loaded")
	}
	passed, failed := 0, 0
	for _, v := range kat.SigVer {
		t.Run(v.Set+"/"+strconv.Itoa(v.TcID), func(t *testing.T) {
			set, err := pqsig.ParseSet(v.Set)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := pqsig.NewPublicKey(set, acvpHex(t, "pk", v.PK))
			if err != nil {
				t.Fatalf("NewPublicKey: %v", err)
			}
			msg := acvpHex(t, "message", v.Message)
			sig := acvpHex(t, "signature", v.Signature)

			// The vector's ML-DSA context is hex-encoded; Go's mldsa binds the
			// context as a byte string, so decode it and pass it through. An
			// empty context decodes to the empty string (the FIPS 204 default).
			ctx := string(acvpHex(t, "context", v.Context))
			verr := pk.Verify(msg, sig, ctx)
			if (verr == nil) != v.Passed {
				if v.Passed {
					t.Errorf("expected verification to PASS, got error: %v", verr)
				} else {
					t.Error("expected verification to FAIL (tampered vector), but it passed")
				}
			}
		})
		if v.Passed {
			passed++
		} else {
			failed++
		}
	}
	t.Logf("ACVP ML-DSA sigVer: %d expected-pass, %d expected-fail", passed, failed)
}
