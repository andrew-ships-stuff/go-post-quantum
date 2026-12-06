// Package pqchan implements a post-quantum secure channel for
// service-to-service communication over TCP, built entirely on Go's
// standard library (crypto/mlkem, crypto/mldsa, crypto/ecdh, crypto/hkdf,
// crypto/cipher).
//
// # What it provides
//
// Two services that each hold an ML-DSA identity key pair and trust each
// other's public key can open a mutually authenticated, encrypted,
// integrity-protected channel:
//
// orders := pqchan.Dial(ctx, "warehouse:7443", pqchan.Options{...})
// orders.Send(Task{...})
// var reply Result
// orders.Recv(&reply)
//
// # The handshake
//
// The handshake mirrors the structure of a (simplified) TLS 1.3 handshake
// with post-quantum key exchange:
//
//	client → server  hello1: ephemeral X25519 public key,
//	                  ML-KEM-768 encapsulation key, nonce,
//	                  ML-DSA identity + signature (context-bound)
//	server → client  hello2: ephemeral X25519 public key,
//	                  ML-KEM-768 ciphertext (encapsulated to the client key),
//	                  ML-DSA identity + signature over the full transcript
//
// Both sides then derive direction-separated AES-256-GCM record keys with
// HKDF-SHA256 from the transcript hash and the 64-byte hybrid secret
// (X25519 ECDH output || ML-KEM shared secret). Every record is sealed with
// a per-direction sequence number as nonce and additional authenticated
// data, giving integrity, replay, and reordering protection.
//
// Security properties:
//
//   - Confidentiality against quantum computers: the session secret depends
//     on ML-KEM-768 (FIPS 203), so "harvest now, decrypt later" attackers
//     cannot recover it with a future quantum computer. The X25519 component
//     keeps classical security guarantees too (hybrid construction).
//   - Mutual authentication: both endpoints prove possession of their
//     ML-DSA (FIPS 204) identity keys by signing the handshake transcript;
//     signatures are context-bound to pqchan so they cannot be replayed in
//     other protocols.
//   - Forward secrecy of the classical component and transcript binding:
//     ephemeral X25519 keys per session; the key schedule hashes the entire
//     transcript, so any tampering breaks key derivation.
//
// # What it does NOT do
//
//   - It is not a replacement for mTLS in a public PKI. Identity trust is
//     explicit (key files) or TOFU (see TrustSet). In production, integrate
//     these identities with your service mesh / SPIFFE-style infrastructure.
//   - It does not do key rotation, session resumption, or ALPN. It is a
//     building block for learning and for zero-trust service meshes that
//     need PQ service identity today, on stock Go.
package pqchan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

// DefaultMaxMessageSize is the largest plaintext that fits the record's
// 16-bit ciphertext length after the 16-byte AES-GCM tag.
const DefaultMaxMessageSize = math.MaxUint16 - maxRecordOverhead

// DefaultHandshakeTimeout bounds how long a handshake may take.
const DefaultHandshakeTimeout = 10 * time.Second

// Options configures a pqchan endpoint.
type Options struct {
	// Identity is the ML-DSA key pair this endpoint authenticates with.
	// Required.
	Identity *pqsig.KeyPair

	// Trust decides which peer identities are accepted. Required.
	Trust *TrustSet

	// MaxMessageSize bounds plaintext record size (default 65,519 bytes).
	MaxMessageSize int

	// HandshakeTimeout bounds the handshake (default 10s).
	HandshakeTimeout time.Duration

	// Logger receives handshake and error diagnostics (default: discard).
	Logger *log.Logger
}

func (o *Options) logger() *log.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return log.New(io.Discard, "", 0)
}

func (o *Options) maxMessage() int {
	if o.MaxMessageSize > 0 {
		return o.MaxMessageSize
	}
	return DefaultMaxMessageSize
}

func (o *Options) handshakeTimeout() time.Duration {
	if o.HandshakeTimeout > 0 {
		return o.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func (o *Options) validate() error {
	if o.Identity == nil {
		return errors.New("pqchan: Options.Identity is required")
	}
	if o.Trust == nil {
		return errors.New("pqchan: Options.Trust is required")
	}
	return nil
}

func (o *Options) setDeadline(ctx context.Context, conn net.Conn) error {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(o.handshakeTimeout())
	}
	return conn.SetDeadline(dl)
}

// --- Conn ---

// Conn is an established pqchan connection. Messages are JSON-encoded and
// delivered as length-checked, authenticated records. Conn is safe for
// concurrent use (one writer at a time; one reader at a time).
type Conn struct {
	nc     net.Conn
	br     *bufio.Reader
	role   Role
	sendMu sync.Mutex
	recvMu sync.Mutex

	sendAEAD keyAEAD
	recvAEAD keyAEAD
	sendSeq  uint64
	recvSeq  uint64

	info     HandshakeInfo
	remote   pqsig.PublicKey
	maxMsg   int
	logger   *log.Logger
	closed   atomic.Bool
	closeErr error
}

func newConn(nc net.Conn, role Role, sendAEAD, recvAEAD keyAEAD, info HandshakeInfo, remote pqsig.PublicKey, o *Options) *Conn {
	return &Conn{
		nc:       nc,
		br:       bufio.NewReader(nc),
		role:     role,
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
		info:     info,
		remote:   remote,
		maxMsg:   o.maxMessage(),
		logger:   o.logger(),
	}
}

// Info returns the handshake summary for this connection.
func (c *Conn) Info() HandshakeInfo { return c.info }

// RemoteIdentity returns the peer's ML-DSA public key.
func (c *Conn) RemoteIdentity() pqsig.PublicKey { return c.remote }

// RemoteAddr returns the peer's network address.
func (c *Conn) RemoteAddr() net.Addr { return c.nc.RemoteAddr() }

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.nc.LocalAddr() }

// Send marshals msg as JSON and sends it as one authenticated record.
func (c *Conn) Send(msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("pqchan: marshal message: %w", err)
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.Load() {
		return errors.New("pqchan: connection closed")
	}
	if c.sendSeq == math.MaxUint64 {
		return errors.New("pqchan: record sequence exhausted")
	}
	if err := writeRecord(c.nc, c.sendAEAD, c.sendSeq, recAppData, data, c.maxMsg); err != nil {
		return err
	}
	c.sendSeq++
	return nil
}

// Recv reads one authenticated record and unmarshals its JSON payload into
// msg. It blocks until a record arrives or the connection closes.
func (c *Conn) Recv(msg any) error {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if c.closed.Load() {
		return errors.New("pqchan: connection closed")
	}
	for {
		if c.recvSeq == math.MaxUint64 {
			return errors.New("pqchan: record sequence exhausted")
		}
		recType, plaintext, err := readRecord(c.br, c.recvAEAD, c.recvSeq, c.maxMsg)
		if err != nil {
			return err
		}
		c.recvSeq++
		switch recType {
		case recClose:
			return io.EOF // peer sent close notify
		case recAppData:
			if err := json.Unmarshal(plaintext, msg); err != nil {
				return fmt.Errorf("pqchan: unmarshal message: %w", err)
			}
			return nil
		default:
			// Unknown record types are ignored for forward compatibility.
			c.logger.Printf("pqchan: ignoring unknown record type 0x%02x", recType)
		}
	}
}

// Close sends a close-notify record (best effort) and closes the connection.
func (c *Conn) Close() error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.Load() {
		return nil
	}
	c.closed.Store(true)
	if c.sendSeq != math.MaxUint64 {
		_ = writeRecord(c.nc, c.sendAEAD, c.sendSeq, recClose, nil, 16)
	}
	err := c.nc.Close()
	if err != nil {
		c.closeErr = err
	}
	return err
}

// --- Listener ---

// Listener accepts incoming pqchan connections.
type Listener struct {
	lc     net.Listener
	opts   Options
	logger *log.Logger
}

// Listen starts a pqchan server on addr.
func Listen(addr string, opts Options) (*Listener, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	lc, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("pqchan: listen %s: %w", addr, err)
	}
	return &Listener{lc: lc, opts: opts, logger: opts.logger()}, nil
}

// Addr returns the listener's local address.
func (l *Listener) Addr() net.Addr { return l.lc.Addr() }

// Accept waits for and returns the next authenticated connection.
func (l *Listener) Accept() (*Conn, error) {
	nc, err := l.lc.Accept()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.opts.handshakeTimeout())
	defer cancel()
	conn, err := l.opts.serverHandshake(ctx, nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	l.logger.Printf("pqchan: accepted %s connection from %s (peer %s)",
		conn.role, nc.RemoteAddr(), conn.info.RemoteIdentityFingerprint)
	return conn, nil
}

// Close stops the listener.
func (l *Listener) Close() error { return l.lc.Close() }

// --- Dial / ServeConn helpers ---

// Dial establishes an outbound pqchan connection to addr.
func Dial(ctx context.Context, addr string, opts Options) (*Conn, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("pqchan: dial %s: %w", addr, err)
	}
	conn, err := opts.clientHandshake(ctx, nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	opts.logger().Printf("pqchan: connected to %s (peer %s)", addr, conn.info.RemoteIdentityFingerprint)
	return conn, nil
}

// Server performs a server handshake over an already-established
// connection (e.g. one accepted by your own net.Listener, or upgraded from
// an existing transport).
func Server(conn net.Conn, opts Options) (*Conn, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), opts.handshakeTimeout())
	defer cancel()
	return opts.serverHandshake(ctx, conn)
}

// Client performs a client handshake over an already-established connection.
func Client(ctx context.Context, conn net.Conn, opts Options) (*Conn, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	return opts.clientHandshake(ctx, conn)
}

// DefaultLogger returns a logger writing to stderr with the "pqchan" prefix.
func DefaultLogger() *log.Logger {
	return log.New(os.Stderr, "pqchan: ", log.LstdFlags)
}
