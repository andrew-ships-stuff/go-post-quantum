//go:build liboqs

package oqsx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

const maxFrame = 1 << 20

func Version() string       { return oqs.LiboqsVersion() }
func EnabledKEMs() []string { return oqs.EnabledKEMs() }
func WriteFrame(w io.Writer, b []byte) error {
	if len(b) > maxFrame {
		return fmt.Errorf("oqsx: frame too large")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err := io.Copy(w, bytes.NewReader(b))
	return err
}
func ReadFrame(r io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n > maxFrame {
		return nil, fmt.Errorf("oqsx: frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// Server generates a fresh KEM key, sends the public key, decapsulates the
// client's ciphertext, and returns the shared secret to the local demo caller.
// The protocol provides no peer authentication or encryption by itself.
func Server(rw io.ReadWriter, algorithm string) ([]byte, error) {
	var kem oqs.KeyEncapsulation
	defer kem.Clean()
	if err := kem.Init(algorithm, nil); err != nil {
		return nil, err
	}
	pub, err := kem.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(rw, pub); err != nil {
		return nil, err
	}
	ct, err := ReadFrame(rw)
	if err != nil {
		return nil, err
	}
	return kem.DecapSecret(ct)
}
func Client(rw io.ReadWriter, algorithm string) ([]byte, error) {
	var kem oqs.KeyEncapsulation
	defer kem.Clean()
	if err := kem.Init(algorithm, nil); err != nil {
		return nil, err
	}
	pub, err := ReadFrame(rw)
	if err != nil {
		return nil, err
	}
	ct, ss, err := kem.EncapSecret(pub)
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(rw, ct); err != nil {
		return nil, err
	}
	return ss, nil
}
