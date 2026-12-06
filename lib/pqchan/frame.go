package pqchan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// Record types.
const (
	recAppData byte = 0x17
	recClose   byte = 0x16
)

// keyAEAD is the per-direction AES-256-GCM AEAD used for record protection.
type keyAEAD = cipher.AEAD

// newAEAD builds an AES-256-GCM AEAD from a 32-byte key.
func newAEAD(key []byte) (keyAEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pqchan: new AES: %w", err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pqchan: new GCM: %w", err)
	}
	return a, nil
}

// maxRecordOverhead is the GCM tag size added to every record.
const maxRecordOverhead = 16

// writeRecord seals plaintext into a wire record:
//
//	type(1) || seq(8, big endian) || ctLen(2, big endian) || ciphertext||tag
//
// The nonce is 4 zero bytes || seq; the sequence number is also the AEAD
// additional authenticated data, so records cannot be reordered, replayed,
// truncated, or spliced across directions without detection.
func writeRecord(w io.Writer, aead keyAEAD, seq uint64, recType byte, plaintext []byte, maxPlaintext int) error {
	if len(plaintext) > maxPlaintext {
		return fmt.Errorf("pqchan: message of %d bytes exceeds limit %d", len(plaintext), maxPlaintext)
	}
	if len(plaintext) > math.MaxUint16-maxRecordOverhead {
		return fmt.Errorf("pqchan: message of %d bytes exceeds 16-bit record capacity", len(plaintext))
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)

	var header [11]byte
	header[0] = recType
	binary.BigEndian.PutUint64(header[1:9], seq)
	// #nosec G115 -- the capacity check above bounds this value by MaxUint16.
	binary.BigEndian.PutUint16(header[9:11], uint16(len(plaintext)+maxRecordOverhead))

	// #nosec G407 -- nonce is direction-keyed and sequence-derived, never reused.
	ct := aead.Seal(nil, nonce[:], plaintext, header[:9])
	buf := make([]byte, 0, len(header)+len(ct))
	buf = append(buf, header[:]...)
	buf = append(buf, ct...)
	_, err := io.Copy(w, bytes.NewReader(buf))
	return err
}

// readRecord reads and verifies one record, returning its type and
// plaintext. The expected sequence number must match the record's.
func readRecord(r io.Reader, aead keyAEAD, wantSeq uint64, maxPlaintext int) (byte, []byte, error) {
	var header [11]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	recType := header[0]
	seq := binary.BigEndian.Uint64(header[1:9])
	ctLen := binary.BigEndian.Uint16(header[9:11])
	if seq != wantSeq {
		return 0, nil, fmt.Errorf("pqchan: record sequence %d, want %d (replay or desync?)", seq, wantSeq)
	}
	if int(ctLen) < maxRecordOverhead {
		return 0, nil, fmt.Errorf("pqchan: record too short (%d bytes)", ctLen)
	}
	if int(ctLen)-maxRecordOverhead > maxPlaintext {
		return 0, nil, fmt.Errorf("pqchan: record plaintext %d bytes exceeds limit %d", int(ctLen)-maxRecordOverhead, maxPlaintext)
	}
	buf := make([]byte, ctLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	plaintext, err := aead.Open(nil, nonce[:], buf, header[:9])
	if err != nil {
		return 0, nil, fmt.Errorf("pqchan: record authentication failed: %w", err)
	}
	return recType, plaintext, nil
}
