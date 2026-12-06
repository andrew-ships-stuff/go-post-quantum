package pqchan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

// TrustSet decides which peer ML-DSA identities a pqchan endpoint accepts.
//
// Two modes are supported:
//
//   - Explicit: a fixed set of authorized public keys (loaded from PEM files
//     or constructed in code). This is the recommended production model —
//     it is effectively a small PQ PKI where you distribute service
//     identities out-of-band.
//   - TOFU ("trust on first use"): the first peer identity seen by a TrustSet
//     is pinned to a JSON file on disk. A TOFU file accepts one peer. Convenient for demos
//     and self-hosted setups; it inherits SSH's TOFU weaknesses (a MITM on
//     the very first connection is trusted), so prefer explicit keys when
//     you can.
type TrustSet struct {
	mu       sync.Mutex
	keys     map[string]struct{} // fingerprints of explicitly trusted keys
	explicit bool
	tofuPath string
	pins     map[string]tofuPin // loaded TOFU pins
}

type tofuPin struct {
	KeyPEM      string    `json:"key_pem"`
	Fingerprint string    `json:"fingerprint"`
	PinnedAt    time.Time `json:"pinned_at"`
}

type tofuFile struct {
	Version int                `json:"version"`
	Pins    map[string]tofuPin `json:"pins"`
}

// TrustKeys returns a TrustSet containing exactly the given public keys.
func TrustKeys(pubs ...pqsig.PublicKey) *TrustSet {
	t := &TrustSet{
		keys:     make(map[string]struct{}, len(pubs)),
		explicit: true,
		pins:     make(map[string]tofuPin),
	}
	for _, pub := range pubs {
		t.keys[pub.Fingerprint()] = struct{}{}
	}
	return t
}

// TrustFromFiles loads public keys from PEM files (as produced by
// `gopq keys gen` or pqsig.MarshalPublicPEM) into an explicit TrustSet.
func TrustFromFiles(paths ...string) (*TrustSet, error) {
	t := &TrustSet{
		keys:     make(map[string]struct{}),
		explicit: true,
		pins:     make(map[string]tofuPin),
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("pqchan: read trust file %s: %w", p, err)
		}
		pub, err := pqsig.LoadPublicPEM(data)
		if err != nil {
			return nil, fmt.Errorf("pqchan: parse trust file %s: %w", p, err)
		}
		t.keys[pub.Fingerprint()] = struct{}{}
	}
	return t, nil
}

// TrustFromGlob loads an explicit peer allowlist from matching PEM files.
// An empty match is an error so a mistyped mount path cannot start a service
// with an unintended trust policy.
func TrustFromGlob(pattern string) (*TrustSet, error) {
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("pqchan: invalid trust pattern: %w", err)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("pqchan: no trusted peer keys match %q", pattern)
	}
	return TrustFromFiles(paths...)
}

// TrustTOFU returns a TrustSet that pins peer identities on first use,
// persisting pins to the JSON file at path. The file (and its directory) is
// created if missing.
func TrustTOFU(path string) (*TrustSet, error) {
	t := &TrustSet{
		keys:     make(map[string]struct{}),
		tofuPath: path,
		pins:     make(map[string]tofuPin),
	}
	data, err := os.ReadFile(path)
	if err == nil {
		var f tofuFile
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("pqchan: parse TOFU file %s: %w", path, err)
		}
		if f.Version != 1 || len(f.Pins) > 1 {
			return nil, fmt.Errorf("pqchan: TOFU file %s has unsupported version or multiple peer pins", path)
		}
		t.pins = f.Pins
		if t.pins == nil {
			t.pins = make(map[string]tofuPin)
		}
		for fp, pin := range t.pins {
			pub, err := pqsig.LoadPublicPEM([]byte(pin.KeyPEM))
			if err != nil || pin.Fingerprint != fp || pub.Fingerprint() != fp {
				return nil, fmt.Errorf("pqchan: TOFU file %s has an invalid peer pin", path)
			}
			t.keys[fp] = struct{}{}
		}
		return t, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("pqchan: read TOFU file %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("pqchan: create TOFU dir: %w", err)
	}
	if err := t.persistTOFU(); err != nil {
		return nil, err
	}
	return t, nil
}

// Add explicitly trusts a public key (in-memory).
func (t *TrustSet) Add(pub pqsig.PublicKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.keys == nil {
		t.keys = make(map[string]struct{})
	}
	t.keys[pub.Fingerprint()] = struct{}{}
}

// Verify checks a peer identity against the trust policy. In TOFU mode only
// the first key is pinned; subsequent unknown keys are rejected.
func (t *TrustSet) Verify(pub pqsig.PublicKey) error {
	fp := pub.Fingerprint()
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.keys[fp]; ok {
		return nil
	}
	if t.tofuPath == "" {
		return fmt.Errorf("identity %s is not in the trust set (use TrustKeys/TrustFromFiles or TOFU mode)", fp)
	}
	if len(t.pins) != 0 {
		return fmt.Errorf("pqchan: identity %s does not match the pinned TOFU peer", fp)
	}
	if t.pins == nil {
		t.pins = make(map[string]tofuPin)
	}
	pemBytes, err := pub.MarshalPEM()
	if err != nil {
		return fmt.Errorf("pqchan: marshal pinned key: %w", err)
	}
	t.pins[fp] = tofuPin{
		KeyPEM:      string(pemBytes),
		Fingerprint: fp,
		PinnedAt:    time.Now().UTC(),
	}
	t.keys[fp] = struct{}{}
	if err := t.persistTOFU(); err != nil {
		delete(t.pins, fp)
		delete(t.keys, fp)
		return err
	}
	return nil
}

// Trusted returns the fingerprints of currently trusted/pinned keys.
func (t *TrustSet) Trusted() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, 0, len(t.keys))
	for fp := range t.keys {
		out = append(out, fp)
	}
	return out
}

func (t *TrustSet) persistTOFU() error {
	f := tofuFile{Version: 1, Pins: t.pins}
	data, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return err
	}
	tmp := t.tofuPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("pqchan: write TOFU file: %w", err)
	}
	if err := os.Rename(tmp, t.tofuPath); err != nil {
		return fmt.Errorf("pqchan: rename TOFU file: %w", err)
	}
	return nil
}

// LoadIdentity loads an ML-DSA private key PEM file.
func LoadIdentity(path string) (*pqsig.KeyPair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pqchan: read identity %s: %w", path, err)
	}
	kp, err := pqsig.LoadPrivatePEM(data)
	if err != nil {
		return nil, fmt.Errorf("pqchan: parse identity %s: %w", path, err)
	}
	return kp, nil
}

// LoadOrCreateIdentity persists a demo identity so TOFU pins remain valid
// across process restarts. Concurrent first creation needs external locking.
func LoadOrCreateIdentity(dir, base string) (*pqsig.KeyPair, error) {
	path := filepath.Join(dir, base+".key")
	if _, err := os.Stat(path); err == nil {
		return LoadIdentity(path)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		return nil, err
	}
	if _, _, err := SaveKeyPair(dir, base, kp, false); err != nil {
		return nil, err
	}
	return LoadIdentity(path)
}

// SaveKeyPair writes a key pair's public and private PEM files into dir with
// the given base name (e.g. "warehouse" → warehouse.key / warehouse.pub).
// It is a no-op if the private key file already exists unless force is set.
func SaveKeyPair(dir, base string, kp *pqsig.KeyPair, force bool) (privPath, pubPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("pqchan: create key dir: %w", err)
	}
	privPath = filepath.Join(dir, base+".key")
	pubPath = filepath.Join(dir, base+".pub")
	if !force {
		if _, err := os.Stat(privPath); err == nil {
			return privPath, pubPath, nil
		}
	}
	privPEM, err := kp.MarshalPrivatePEM()
	if err != nil {
		return "", "", err
	}
	pubPEM, err := kp.MarshalPublicPEM()
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("pqchan: write private key: %w", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("pqchan: write public key: %w", err)
	}
	return privPath, pubPath, nil
}

// IsPrivateKeyPEM reports whether data looks like an ML-DSA private key PEM.
func IsPrivateKeyPEM(data []byte) bool {
	return strings.Contains(string(data), "Private Key")
}
