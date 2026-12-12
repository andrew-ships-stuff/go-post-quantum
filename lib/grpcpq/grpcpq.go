// Package grpcpq provides building blocks for post-quantum hardened gRPC
// services in Go.
//
// It layers two independent post-quantum protections:
//
//  1. Transport security (network layer): gRPC over TLS 1.3. Because
//     grpc-go uses crypto/tls under the hood, Go 1.24+ automatically offers
//     the X25519MLKEM768 hybrid post-quantum key exchange (ML-KEM-768 +
//     X25519) on every TLS 1.3 connection — no gRPC-specific configuration
//     is needed. Leave CurvePreferences unset for Go's defaults.
//     The interceptors in this package surface the negotiated group per RPC
//     so you can observe and assert PQ negotiation.
//
//  2. Request authentication (application layer): ML-DSA (FIPS 204) signed
//     request metadata. Each RPC carries a signature over
//     timestamp||nonce||method, produced with the caller's ML-DSA identity
//     key and sent in x-pq-* metadata headers. The server verifies it
//     against an allowlist (or, in explicit demo mode, accepts any valid
//     signature). This gives you post-quantum *service identity* on top of
//     the post-quantum transport — the same pattern a zero-trust service
//     mesh would use, with signatures that stay secure against quantum
//     computers. The transport is PQ only when a PQ group is negotiated.
//
// Usage (server):
//
//	creds, _ := grpcpq.ServerTransportSecurity(cert)
//	grpcServer := grpc.NewServer(
//		grpc.Creds(creds),
//		// NOTE: use grpc.ChainUnaryInterceptor / grpc.ChainStreamInterceptor
//		// (the modern composition APIs). The deprecated grpc.UnaryInterceptor /
//		// grpc.StreamInterceptor options were observed to stall unary RPCs
//		// (headers sent, request body never dispatched) when combined with
//		// hand-composed interceptors on grpc-go v1.85.
//		grpc.ChainUnaryInterceptor(
//			grpcpq.PQInfoUnaryInterceptor(),
//			grpcpq.MLDSAAuthUnaryInterceptor(grpcpq.AuthOptions{Trusted: trustedKeys}),
//		),
//		grpc.ChainStreamInterceptor(
//			grpcpq.PQInfoStreamInterceptor(),
//			grpcpq.MLDSAAuthStreamInterceptor(grpcpq.AuthOptions{Trusted: trustedKeys}),
//		),
//	)
//
// Usage (client):
//
//	creds, _ := grpcpq.ClientTransportSecurity("localhost", rootCAs)
//	grpcClient := grpc.NewClient(addr,
//		grpc.WithTransportCredentials(creds),
//		grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(keyPair)),
//		grpc.WithChainStreamInterceptor(grpcpq.MLDSAAuthStreamClientInterceptor(keyPair)),
//	)
package grpcpq

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

// AuthContext binds ML-DSA request signatures to gRPC auth within this
// protocol, preventing signature mix-and-match across protocols.
const AuthContext = "go-post-quantum/grpc-auth/v1"

// Metadata keys carrying the ML-DSA request authentication proof.
const (
	MetadataSignature = "x-pq-signature"  // base64 ML-DSA signature
	MetadataPublicKey = "x-pq-public-key" // base64 encoded ML-DSA public key
	MetadataTimestamp = "x-pq-timestamp"  // unix nanoseconds, decimal
	MetadataNonce     = "x-pq-nonce"      // hex, 16 random bytes
)

// --- transport credentials ---

// ServerTransportSecurity returns gRPC server transport credentials from a
// TLS certificate. Post-quantum key exchange (X25519MLKEM768) is offered
// automatically by Go's crypto/tls defaults on TLS 1.3 — nothing to enable,
// and nothing here that could disable it.
func ServerTransportSecurity(cert tls.Certificate) (credentials.TransportCredentials, error) {
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("grpcpq: certificate is required")
	}
	return credentials.NewServerTLSFromCert(&cert), nil
}

// ClientTransportSecurity returns gRPC client transport credentials.
// rootCAs may be nil (system pool). serverOverride sets the SNI/verification
// name when it differs from the dial target (e.g. connecting to an IP with a
// cert issued for "localhost").
func ClientTransportSecurity(serverOverride string, rootCAs *x509.CertPool) (credentials.TransportCredentials, error) {
	return credentials.NewClientTLSFromCert(rootCAs, serverOverride), nil
}

// --- PQ info extraction ---

// PQInfo describes the TLS key exchange that carried an RPC.
type PQInfo struct {
	// Group is the IANA name of the negotiated key exchange group.
	Group string
	// GroupID is the numeric TLS group ID.
	GroupID uint32
	// GroupDescription explains the group's construction.
	GroupDescription string
	// CipherSuite is the negotiated cipher suite name.
	CipherSuite string
	// TLSVersion is the negotiated TLS version name.
	TLSVersion string
	// PostQuantum reports whether the key exchange is quantum resistant.
	PostQuantum bool
}

// String renders a one-line summary.
func (p PQInfo) String() string {
	return fmt.Sprintf("%s (0x%x) pq=%t over %s/%s", p.Group, p.GroupID, p.PostQuantum, p.TLSVersion, p.CipherSuite)
}

type pqInfoKey struct{}

// withPQInfo stores PQ info in the request context.
func withPQInfo(ctx context.Context, info PQInfo) context.Context {
	return context.WithValue(ctx, pqInfoKey{}, info)
}

// PQInfoFromContext returns the PQ info of the TLS connection carrying the
// current RPC, if available (server-side interceptors populate it).
func PQInfoFromContext(ctx context.Context) (PQInfo, bool) {
	info, ok := ctx.Value(pqInfoKey{}).(PQInfo)
	return info, ok
}

// extractPQInfo pulls the negotiated TLS state out of gRPC peer auth info.
// grpc-go's TLS credentials hand back a credentials.TLSInfo carrying the
// underlying tls.ConnectionState.
func extractPQInfo(ctx context.Context) (PQInfo, bool) {
	pr, ok := peer.FromContext(ctx)
	if !ok || pr.AuthInfo == nil {
		return PQInfo{}, false
	}
	ti, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return PQInfo{}, false
	}
	state := ti.State
	group := tlsq.GroupInfo(state.CurveID)
	return PQInfo{
		Group:            group.Name,
		GroupID:          uint32(group.ID),
		GroupDescription: group.Description,
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		TLSVersion:       tlsq.VersionName(state.Version),
		PostQuantum:      group.PostQuantum,
	}, true
}

// PQInfoUnaryInterceptor records the negotiated post-quantum TLS group of
// each unary RPC in the request context (see PQInfoFromContext).
func PQInfoUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info, ok := extractPQInfo(ctx); ok {
			ctx = withPQInfo(ctx, info)
		}
		return handler(ctx, req)
	}
}

// PQInfoStreamInterceptor is the streaming counterpart of
// PQInfoUnaryInterceptor.
func PQInfoStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info, ok := extractPQInfo(ss.Context()); ok {
			ss = &wrappedStream{ServerStream: ss, ctx: withPQInfo(ss.Context(), info)}
		}
		return handler(srv, ss)
	}
}

type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context { return w.ctx }

// --- ML-DSA request authentication ---

// AuthOptions configures the ML-DSA request authentication interceptors.
type AuthOptions struct {
	// Trusted is the allowlist of caller ML-DSA public keys. When empty and
	// AllowAny is false, every authenticated request is rejected.
	Trusted []pqsig.PublicKey
	// AllowAny accepts any caller whose signature verifies against the key
	// it presents (no allowlist). DEMO/DEBUG ONLY — equivalent to no
	// authentication beyond possession of a valid key.
	AllowAny bool
	// MaxClockSkew bounds caller timestamp skew (default 60s).
	MaxClockSkew time.Duration
	// Logger receives auth diagnostics (default: discard).
	Logger *log.Logger
}

func (o AuthOptions) withDefaults() AuthOptions {
	if o.MaxClockSkew == 0 {
		o.MaxClockSkew = 60 * time.Second
	}
	if o.Logger == nil {
		o.Logger = log.New(discardWriter{}, "", 0)
	}
	return o
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// replayCache remembers seen nonces in a bounded map. When full, it removes
// expired entries and rejects new requests until capacity is available.
type replayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	ttl     time.Duration
	max     int
}

func newReplayCache(ttl time.Duration, max int) *replayCache {
	return &replayCache{entries: make(map[string]time.Time), ttl: ttl, max: max}
}

// seen reports whether key was already used or the cache is full, otherwise
// records it. A full cache fails closed so an old nonce cannot be replayed.
func (c *replayCache) seen(key string) (replay, full bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= c.max {
		for k, t := range c.entries {
			if now.Sub(t) > c.ttl {
				delete(c.entries, k)
			}
		}
	}
	if _, dup := c.entries[key]; dup {
		return true, false
	}
	if len(c.entries) >= c.max {
		return false, true
	}
	c.entries[key] = now
	return false, false
}

// authPayload builds the canonical signed payload:
// timestamp(8B BE) || nonce(16B) || full method name.
func authPayload(timestampNs int64, nonce []byte, method string) []byte {
	payload := make([]byte, 0, 8+len(nonce)+len(method))
	var ts [8]byte
	// #nosec G115 -- the protocol preserves the signed int64 bit pattern on wire.
	binary.BigEndian.PutUint64(ts[:], uint64(timestampNs))
	payload = append(payload, ts[:]...)
	payload = append(payload, nonce...)
	payload = append(payload, []byte(method)...)
	return payload
}

// verifyAuthMetadata checks the x-pq-* metadata on a server-side context.
func verifyAuthMetadata(ctx context.Context, method string, opts AuthOptions, cache *replayCache) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return fmt.Errorf("grpcpq: missing metadata")
	}
	get := func(key string) (string, bool) {
		vals := md.Get(key)
		if len(vals) == 0 || vals[0] == "" {
			return "", false
		}
		return vals[0], true
	}
	sigB64, ok := get(MetadataSignature)
	if !ok {
		return fmt.Errorf("grpcpq: missing %s metadata (client not using ML-DSA auth?)", MetadataSignature)
	}
	pubB64, ok := get(MetadataPublicKey)
	if !ok {
		return fmt.Errorf("grpcpq: missing %s metadata", MetadataPublicKey)
	}
	tsStr, ok := get(MetadataTimestamp)
	if !ok {
		return fmt.Errorf("grpcpq: missing %s metadata", MetadataTimestamp)
	}
	nonceHex, ok := get(MetadataNonce)
	if !ok {
		return fmt.Errorf("grpcpq: missing %s metadata", MetadataNonce)
	}

	timestampNs, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return fmt.Errorf("grpcpq: bad timestamp: %w", err)
	}
	skew := time.Since(time.Unix(0, timestampNs))
	if skew < 0 {
		skew = -skew
	}
	if skew > opts.MaxClockSkew {
		return fmt.Errorf("grpcpq: timestamp skew %v exceeds %v", skew, opts.MaxClockSkew)
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 16 {
		return fmt.Errorf("grpcpq: bad nonce (want 16 random bytes, hex)")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("grpcpq: bad signature encoding: %w", err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return fmt.Errorf("grpcpq: bad public key encoding: %w", err)
	}

	// Determine the parameter set from the key size (the wire format carries
	// raw encoded keys, so we try each set).
	var pub pqsig.PublicKey
	var verified bool
	for _, name := range []string{"44", "65", "87"} {
		set, err := pqsig.ParseSet(name)
		if err != nil {
			continue
		}
		candidate, err := pqsig.NewPublicKey(set, pubBytes)
		if err != nil {
			continue
		}
		payload := authPayload(timestampNs, nonce, method)
		if err := candidate.Verify(payload, sig, AuthContext); err != nil {
			continue
		}
		pub = candidate
		verified = true
		break
	}
	if !verified {
		return fmt.Errorf("grpcpq: signature verification failed")
	}

	if !opts.AllowAny {
		trusted := false
		for _, t := range opts.Trusted {
			if t.Fingerprint() == pub.Fingerprint() {
				trusted = true
				break
			}
		}
		if !trusted {
			return fmt.Errorf("grpcpq: caller key %s is not trusted", pub.Fingerprint())
		}
	}

	replayKey := pub.Fingerprint() + "|" + nonceHex + "|" + tsStr
	if replay, full := cache.seen(replayKey); replay {
		return fmt.Errorf("grpcpq: replayed request detected")
	} else if full {
		return fmt.Errorf("grpcpq: replay cache full")
	}

	opts.Logger.Printf("grpcpq: ML-DSA auth ok for %s from key %s", method, pub.Fingerprint())
	return nil
}

// MLDSAAuthUnaryInterceptor verifies ML-DSA signed request metadata on
// unary RPCs (server-side).
func MLDSAAuthUnaryInterceptor(opts AuthOptions) grpc.UnaryServerInterceptor {
	o := opts.withDefaults()
	cache := newReplayCache(5*time.Minute, 8192)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := verifyAuthMetadata(ctx, info.FullMethod, o, cache); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// MLDSAAuthStreamInterceptor verifies ML-DSA signed request metadata on
// streaming RPCs (server-side).
func MLDSAAuthStreamInterceptor(opts AuthOptions) grpc.StreamServerInterceptor {
	o := opts.withDefaults()
	cache := newReplayCache(5*time.Minute, 8192)
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := verifyAuthMetadata(ss.Context(), info.FullMethod, o, cache); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

// attachAuthMetadata signs the outgoing RPC and appends x-pq-* metadata.
func attachAuthMetadata(ctx context.Context, kp *pqsig.KeyPair, method string) (context.Context, error) {
	if kp == nil {
		return nil, fmt.Errorf("grpcpq: nil identity key pair")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("grpcpq: nonce: %w", err)
	}
	timestampNs := time.Now().UnixNano()
	payload := authPayload(timestampNs, nonce, method)
	sig, err := kp.Sign(payload, AuthContext)
	if err != nil {
		return nil, fmt.Errorf("grpcpq: sign: %w", err)
	}
	return metadata.AppendToOutgoingContext(ctx,
		MetadataSignature, base64.StdEncoding.EncodeToString(sig),
		MetadataPublicKey, base64.StdEncoding.EncodeToString(kp.Public().Bytes()),
		MetadataTimestamp, strconv.FormatInt(timestampNs, 10),
		MetadataNonce, hex.EncodeToString(nonce),
	), nil
}

// MLDSAAuthUnaryClientInterceptor signs every unary RPC with the caller's
// ML-DSA identity (client-side).
func MLDSAAuthUnaryClientInterceptor(kp *pqsig.KeyPair) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		signedCtx, err := attachAuthMetadata(ctx, kp, method)
		if err != nil {
			return err
		}
		return invoker(signedCtx, method, req, reply, cc, opts...)
	}
}

// MLDSAAuthStreamClientInterceptor signs every streaming RPC with the
// caller's ML-DSA identity (client-side).
func MLDSAAuthStreamClientInterceptor(kp *pqsig.KeyPair) grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		signedCtx, err := attachAuthMetadata(ctx, kp, method)
		if err != nil {
			return nil, err
		}
		return streamer(signedCtx, desc, cc, method, opts...)
	}
}

// ChainInterceptors composes server unary interceptors left-to-right: the
// first interceptor in the list runs first, and the last receives the final
// handler.
//
// Deprecated: prefer grpc.ChainUnaryInterceptor / grpc.ChainStreamInterceptor,
// which compose interceptors natively. (The deprecated grpc.UnaryInterceptor
// server option misbehaves with hand-composed chains on grpc-go v1.85.)
// This helper remains for callers that need a single composed
// grpc.UnaryServerInterceptor value, e.g. inside a custom transport wrapper.
func ChainInterceptors(is ...grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		h := handler
		for i := len(is) - 1; i >= 0; i-- {
			interceptor := is[i]
			// Capture the current tail so each wrapper calls the interceptor
			// behind it. Referencing h directly made every wrapper call itself
			// (infinite recursion) once the loop reassigned h.
			next := h
			h = func(ctx context.Context, req any) (any, error) {
				return interceptor(ctx, req, info, next)
			}
		}
		return h(ctx, req)
	}
}

// trustedKeysFromDirectory loads every *.pub PEM file in dir as an allowed
// caller identity.
func trustedKeysFromDirectory(dir string) ([]pqsig.PublicKey, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("grpcpq: read trust dir %s: %w", dir, err)
	}
	var keys []pqsig.PublicKey
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("grpcpq: read %s: %w", e.Name(), err)
		}
		pub, err := pqsig.LoadPublicPEM(data)
		if err != nil {
			return nil, fmt.Errorf("grpcpq: %s: %w", e.Name(), err)
		}
		keys = append(keys, pub)
	}
	return keys, nil
}

// TrustedKeysFromDirectory is the exported form of trustedKeysFromDirectory
// for callers wiring up servers.
func TrustedKeysFromDirectory(dir string) ([]pqsig.PublicKey, error) {
	return trustedKeysFromDirectory(dir)
}
