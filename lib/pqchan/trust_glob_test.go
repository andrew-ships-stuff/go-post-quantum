package pqchan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func TestTrustFromGlobRequiresAndVerifiesPeerKeys(t *testing.T) {
	pattern := filepath.Join(t.TempDir(), "*.peer.pub")
	if _, err := TrustFromGlob(pattern); err == nil {
		t.Fatal("empty allowlist accepted")
	}
	trusted, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	pem, err := trusted.MarshalPublicPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(pattern), "warehouse.peer.pub"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := TrustFromGlob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Verify(trusted.Public()); err != nil {
		t.Fatal(err)
	}
	other, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Verify(other.Public()); err == nil {
		t.Fatal("unknown identity accepted")
	}
}
