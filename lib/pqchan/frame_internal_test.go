package pqchan

// Internal tests for the record layer: these verify the AEAD + sequence
// number binding that makes tampering, reordering, and replay detectable.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
)

func testAEAD(t *testing.T) keyAEAD {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestFrameRoundTrip(t *testing.T) {
	a := testAEAD(t)
	plaintext := []byte("hello quantum world")

	var buf bytes.Buffer
	if err := writeRecord(&buf, a, 0, recAppData, plaintext, DefaultMaxMessageSize); err != nil {
		t.Fatalf("write: %v", err)
	}
	recType, got, err := readRecord(&buf, a, 0, DefaultMaxMessageSize)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if recType != recAppData || !bytes.Equal(got, plaintext) {
		t.Fatalf("mismatch: type=0x%02x got=%q", recType, got)
	}
}

func TestFrameSequenceBinding(t *testing.T) {
	a := testAEAD(t)
	var buf bytes.Buffer
	if err := writeRecord(&buf, a, 7, recAppData, []byte("payload"), DefaultMaxMessageSize); err != nil {
		t.Fatal(err)
	}
	// Reading with the wrong expected sequence number must fail even though
	// the record itself is authentic (replay/reorder protection).
	if _, _, err := readRecord(&buf, a, 6, DefaultMaxMessageSize); err == nil {
		t.Fatal("read with wrong seq succeeded, want failure")
	}
	if _, _, err := readRecord(&buf, a, 8, DefaultMaxMessageSize); err == nil {
		t.Fatal("read with wrong (higher) seq succeeded, want failure")
	}
}

func TestFrameTamperDetected(t *testing.T) {
	a := testAEAD(t)
	plaintext := []byte("do not tamper with me")
	var buf bytes.Buffer
	if err := writeRecord(&buf, a, 0, recAppData, plaintext, DefaultMaxMessageSize); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()

	// Flip a bit in the ciphertext (last byte = last tag byte region).
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, err := readRecord(bytes.NewReader(tampered), a, 0, DefaultMaxMessageSize); err == nil {
		t.Fatal("tampered ciphertext accepted, want authentication failure")
	}

	// Flip a bit in the header (length field) → parse/auth failure.
	tampered2 := append([]byte(nil), raw...)
	tampered2[10] ^= 0x01
	if _, _, err := readRecord(bytes.NewReader(tampered2), a, 0, DefaultMaxMessageSize); err == nil {
		t.Fatal("tampered header accepted, want failure")
	}
}

func TestFrameCrossDirectionRejection(t *testing.T) {
	// A record sealed with the server→client key must not authenticate
	// under the client→server key (direction separation).
	c2s := testAEAD(t)
	s2c := testAEAD(t)
	var buf bytes.Buffer
	if err := writeRecord(&buf, s2c, 0, recAppData, []byte("server says hi"), DefaultMaxMessageSize); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readRecord(&buf, c2s, 0, DefaultMaxMessageSize); err == nil {
		t.Fatal("cross-direction record accepted, want failure")
	}
}

func TestFrameSizeLimit(t *testing.T) {
	a := testAEAD(t)
	var buf bytes.Buffer
	big := make([]byte, 100)
	if err := writeRecord(&buf, a, 0, recAppData, big, 64); err == nil {
		t.Fatal("oversized plaintext accepted, want failure")
	}
	// Truncated record → read failure.
	if err := writeRecord(&buf, a, 0, recAppData, big, DefaultMaxMessageSize); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()[:20]
	if _, _, err := readRecord(bytes.NewReader(raw), a, 0, DefaultMaxMessageSize); err == nil {
		t.Fatal("truncated record accepted, want failure")
	}
}

func TestFrameWireLengthBoundary(t *testing.T) {
	a := testAEAD(t)
	var buf bytes.Buffer
	maximum := make([]byte, DefaultMaxMessageSize)
	if err := writeRecord(&buf, a, 0, recAppData, maximum, DefaultMaxMessageSize+1); err != nil {
		t.Fatalf("maximum frame rejected: %v", err)
	}
	_, got, err := readRecord(&buf, a, 0, DefaultMaxMessageSize)
	if err != nil || len(got) != len(maximum) {
		t.Fatalf("maximum frame did not round trip: len=%d err=%v", len(got), err)
	}
	if err := writeRecord(&buf, a, 1, recAppData, make([]byte, DefaultMaxMessageSize+1), DefaultMaxMessageSize+1); err == nil {
		t.Fatal("16-bit ciphertext length overflow accepted")
	}
}
