package pqchan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func TestTOFUPinsOnlyFirstPeerAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.json")
	first, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatal(err)
	}
	trust, err := TrustTOFU(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.Verify(first.Public()); err != nil {
		t.Fatal(err)
	}
	if err := trust.Verify(replacement.Public()); err == nil {
		t.Fatal("accepted replacement identity")
	}
	reloaded, err := TrustTOFU(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Verify(first.Public()); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Verify(replacement.Public()); err == nil {
		t.Fatal("accepted replacement identity after reload")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f tofuFile
	if err := json.Unmarshal(data, &f); err != nil || len(f.Pins) != 1 {
		t.Fatalf("unexpected pin file: %v, pins=%d", err, len(f.Pins))
	}
}

func TestTOFURejectsAmbiguousPinFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.json")
	data := []byte(`{"version":1,"pins":{"one":{},"two":{}}}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustTOFU(path); err == nil {
		t.Fatal("accepted multiple peer pins")
	}
}
