// Internal tests for grpcpq security-critical units: the replay cache, the
// canonical auth payload layout, verifyAuthMetadata's full rejection matrix
// (missing/malformed metadata, clock skew, signature and context binding,
// trust allowlist, replay detection, parameter-set autodetection), outgoing
// metadata signing, PQ info extraction from TLS peer state, and interceptor
// context injection.
package grpcpq

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

const internalTestMethod = "/greeter.v1.Greeter/SayHello"

func mustKeyPair(t *testing.T, setName string) *pqsig.KeyPair {
	t.Helper()
	set, err := pqsig.ParseSet(setName)
	if err != nil {
		t.Fatalf("ParseSet(%q): %v", setName, err)
	}
	kp, err := pqsig.Generate(set)
	if err != nil {
		t.Fatalf("Generate(%q): %v", setName, err)
	}
	return kp
}

func freshCache() *replayCache { return newReplayCache(5*time.Minute, 8192) }

// signedIncoming runs the real client-signing path and rewraps the outgoing
// metadata as an incoming server context.
func signedIncoming(t *testing.T, kp *pqsig.KeyPair, method string) context.Context {
	t.Helper()
	out, err := attachAuthMetadata(context.Background(), kp, method)
	if err != nil {
		t.Fatalf("attachAuthMetadata: %v", err)
	}
	md, ok := metadata.FromOutgoingContext(out)
	if !ok {
		t.Fatal("attachAuthMetadata produced no metadata")
	}
	return metadata.NewIncomingContext(context.Background(), md)
}

func incomingMD(t *testing.T, ctx context.Context) metadata.MD {
	t.Helper()
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		t.Fatal("context carries no incoming metadata")
	}
	return md
}

// manualAuthContext builds signed auth metadata with full control over the
// timestamp, nonce, signing context, and signature bytes (for tamper cases).
func manualAuthContext(t *testing.T, kp *pqsig.KeyPair, method string, tsNs int64, nonce []byte, signCtx string, mutateSig func([]byte) []byte) context.Context {
	t.Helper()
	if signCtx == "" {
		signCtx = AuthContext
	}
	payload := authPayload(tsNs, nonce, method)
	sig, err := kp.Sign(payload, signCtx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if mutateSig != nil {
		sig = mutateSig(sig)
	}
	md := metadata.MD{}
	md.Set(MetadataSignature, base64.StdEncoding.EncodeToString(sig))
	md.Set(MetadataPublicKey, base64.StdEncoding.EncodeToString(kp.Public().Bytes()))
	md.Set(MetadataTimestamp, strconv.FormatInt(tsNs, 10))
	md.Set(MetadataNonce, hex.EncodeToString(nonce))
	return metadata.NewIncomingContext(context.Background(), md)
}

func testNonce(b byte) []byte {
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = b
	}
	return nonce
}

// --- replay cache ---

func TestReplayCacheBasic(t *testing.T) {
	c := freshCache()
	if replay, full := c.seen("a"); replay || full {
		t.Error("first seen(a) reported a duplicate")
	}
	if replay, _ := c.seen("a"); !replay {
		t.Error("second seen(a) not detected as replay")
	}
	if replay, full := c.seen("b"); replay || full {
		t.Error("first seen(b) reported a duplicate")
	}
}

func TestReplayCacheSweepDropsExpired(t *testing.T) {
	c := newReplayCache(20*time.Millisecond, 1)
	if replay, full := c.seen("a"); replay || full {
		t.Fatal("first seen(a) reported a duplicate")
	}
	time.Sleep(30 * time.Millisecond) // "a" is now expired
	if replay, full := c.seen("b"); replay || full {
		t.Fatal("first seen(b) reported a duplicate")
	}
	if replay, _ := c.seen("b"); !replay {
		t.Error("fresh entry was dropped by the sweep")
	}
}

func TestReplayCacheRejectsWhenFull(t *testing.T) {
	c := newReplayCache(time.Hour, 1)
	_, _ = c.seen("a")
	if replay, full := c.seen("b"); replay || !full {
		t.Error("new key accepted into a full replay cache")
	}
	if len(c.entries) != 1 {
		t.Errorf("cache size = %d, want 1", len(c.entries))
	}
	if replay, _ := c.seen("a"); !replay {
		t.Error("fresh entry was dropped by the sweep")
	}
}

func TestReplayCacheConcurrentSingleWinner(t *testing.T) {
	c := freshCache()
	var wg sync.WaitGroup
	var mu sync.Mutex
	firsts := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if replay, _ := c.seen("shared"); !replay {
				mu.Lock()
				firsts++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firsts != 1 {
		t.Errorf("%d goroutines saw the key as first use, want exactly 1", firsts)
	}
}

// --- auth payload layout ---

func TestAuthPayloadLayout(t *testing.T) {
	cases := []struct {
		name string
		ts   int64
	}{
		{"positive timestamp", 0x0102030405060708},
		{"negative timestamp keeps bit pattern", -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := testNonce(0xaa)
			method := internalTestMethod
			got := authPayload(tc.ts, nonce, method)
			want := make([]byte, 0, 8+len(nonce)+len(method))
			want = append(want, bigEndian8(tc.ts)...)
			want = append(want, nonce...)
			want = append(want, []byte(method)...)
			if !bytes.Equal(got, want) {
				t.Errorf("payload = %x, want %x", got, want)
			}
			if len(got) != 8+16+len(method) {
				t.Errorf("payload length = %d, want %d", len(got), 8+16+len(method))
			}
		})
	}
}

func bigEndian8(v int64) []byte {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b[:]
}

// --- verifyAuthMetadata matrix ---

func TestVerifyAuthMetadataAcceptsTrustedCaller(t *testing.T) {
	kp := mustKeyPair(t, "65")
	ctx := signedIncoming(t, kp, internalTestMethod)
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()
	if err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache()); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
}

func TestVerifyAuthMetadataAllowAny(t *testing.T) {
	kp := mustKeyPair(t, "65")
	ctx := signedIncoming(t, kp, internalTestMethod)
	// No Trusted list: only AllowAny can accept.
	if err := verifyAuthMetadata(ctx, internalTestMethod, AuthOptions{}.withDefaults(), freshCache()); err == nil {
		t.Fatal("request accepted with empty trust list and AllowAny=false")
	}
	if err := verifyAuthMetadata(ctx, internalTestMethod, AuthOptions{AllowAny: true}.withDefaults(), freshCache()); err != nil {
		t.Fatalf("AllowAny rejected a valid signature: %v", err)
	}
}

func TestVerifyAuthMetadataRejectsUntrusted(t *testing.T) {
	kp := mustKeyPair(t, "65")
	other := mustKeyPair(t, "65")
	ctx := signedIncoming(t, kp, internalTestMethod)
	opts := AuthOptions{Trusted: []pqsig.PublicKey{other.Public()}}.withDefaults()
	err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache())
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("error = %v, want not-trusted rejection", err)
	}
}

func TestVerifyAuthMetadataMissingAndMalformed(t *testing.T) {
	kp := mustKeyPair(t, "65")
	base := signedIncoming(t, kp, internalTestMethod)
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()

	if err := verifyAuthMetadata(context.Background(), internalTestMethod, opts, freshCache()); err == nil ||
		!strings.Contains(err.Error(), "missing metadata") {
		t.Errorf("no-metadata error = %v, want missing-metadata", err)
	}

	cases := []struct {
		name   string
		mutate func(md metadata.MD)
		want   string
	}{
		{"missing signature", func(md metadata.MD) { md.Delete(MetadataSignature) }, "missing x-pq-signature"},
		{"missing public key", func(md metadata.MD) { md.Delete(MetadataPublicKey) }, "missing x-pq-public-key"},
		{"missing timestamp", func(md metadata.MD) { md.Delete(MetadataTimestamp) }, "missing x-pq-timestamp"},
		{"missing nonce", func(md metadata.MD) { md.Delete(MetadataNonce) }, "missing x-pq-nonce"},
		{"empty signature value", func(md metadata.MD) { md.Set(MetadataSignature, "") }, "missing x-pq-signature"},
		{"bad timestamp", func(md metadata.MD) { md.Set(MetadataTimestamp, "noon") }, "bad timestamp"},
		{"bad nonce hex", func(md metadata.MD) { md.Set(MetadataNonce, "zz") }, "bad nonce"},
		{"short nonce", func(md metadata.MD) { md.Set(MetadataNonce, hex.EncodeToString(testNonce(1)[:8])) }, "bad nonce"},
		{"bad signature encoding", func(md metadata.MD) { md.Set(MetadataSignature, "!!!") }, "bad signature encoding"},
		{"bad public key encoding", func(md metadata.MD) { md.Set(MetadataPublicKey, "!!!") }, "bad public key encoding"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			md := incomingMD(t, base).Copy()
			tc.mutate(md)
			ctx := metadata.NewIncomingContext(context.Background(), md)
			err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestVerifyAuthMetadataClockSkew(t *testing.T) {
	kp := mustKeyPair(t, "65")
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()
	now := time.Now().UnixNano()

	// Beyond the default 60s bound, in the past and the future.
	for _, tc := range []struct {
		name string
		off  time.Duration
	}{
		{"stale timestamp", -2 * time.Minute},
		{"future timestamp", 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := manualAuthContext(t, kp, internalTestMethod, now+int64(tc.off), testNonce(byte(len(tc.name))), "", nil)
			err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache())
			if err == nil || !strings.Contains(err.Error(), "timestamp skew") {
				t.Fatalf("error = %v, want skew rejection", err)
			}
		})
	}

	// Within the default bound.
	ctx := manualAuthContext(t, kp, internalTestMethod, now-int64(30*time.Second), testNonce(2), "", nil)
	if err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache()); err != nil {
		t.Fatalf("30s-old timestamp rejected with default skew: %v", err)
	}

	// A tighter custom bound rejects the same request.
	tight := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}, MaxClockSkew: time.Second}
	ctx = manualAuthContext(t, kp, internalTestMethod, now-int64(30*time.Second), testNonce(3), "", nil)
	if err := verifyAuthMetadata(ctx, internalTestMethod, tight, freshCache()); err == nil ||
		!strings.Contains(err.Error(), "timestamp skew") {
		t.Fatalf("error = %v, want skew rejection under MaxClockSkew=1s", err)
	}
}

func TestVerifyAuthMetadataSignatureBinding(t *testing.T) {
	kp := mustKeyPair(t, "65")
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()
	ts := time.Now().UnixNano()

	cases := []struct {
		name string
		ctx  context.Context
	}{
		{
			name: "signed under a foreign context",
			ctx:  manualAuthContext(t, kp, internalTestMethod, ts, testNonce(4), "some-other/protocol/v1", nil),
		},
		{
			name: "tampered signature",
			ctx: manualAuthContext(t, kp, internalTestMethod, ts, testNonce(5), "", func(sig []byte) []byte {
				bad := append([]byte(nil), sig...)
				bad[len(bad)/2] ^= 0x01
				return bad
			}),
		},
		{
			name: "signed for a different method",
			ctx:  manualAuthContext(t, kp, "/other.Service/Other", ts, testNonce(6), "", nil),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyAuthMetadata(tc.ctx, internalTestMethod, opts, freshCache())
			if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
				t.Fatalf("error = %v, want verification failure", err)
			}
		})
	}

	// Public key bytes that fit no parameter set must be rejected.
	md := incomingMD(t, signedIncoming(t, kp, internalTestMethod)).Copy()
	md.Set(MetadataPublicKey, base64.StdEncoding.EncodeToString(make([]byte, 10)))
	err := verifyAuthMetadata(metadata.NewIncomingContext(context.Background(), md), internalTestMethod, opts, freshCache())
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("error = %v, want verification failure for unparsable public key", err)
	}
}

func TestVerifyAuthMetadataAllParameterSets(t *testing.T) {
	// The wire format carries raw encoded keys; the server must autodetect
	// 44/65/87 by trial.
	for _, name := range []string{"44", "65", "87"} {
		t.Run("ML-DSA-"+name, func(t *testing.T) {
			kp := mustKeyPair(t, name)
			ctx := signedIncoming(t, kp, internalTestMethod)
			opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()
			if err := verifyAuthMetadata(ctx, internalTestMethod, opts, freshCache()); err != nil {
				t.Fatalf("valid ML-DSA-%s request rejected: %v", name, err)
			}
		})
	}
}

func TestVerifyAuthMetadataDetectsReplay(t *testing.T) {
	kp := mustKeyPair(t, "65")
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}.withDefaults()
	cache := freshCache()

	ctx := signedIncoming(t, kp, internalTestMethod)
	if err := verifyAuthMetadata(ctx, internalTestMethod, opts, cache); err != nil {
		t.Fatalf("first use rejected: %v", err)
	}
	// Identical metadata (same nonce+timestamp) replayed must be rejected.
	if err := verifyAuthMetadata(ctx, internalTestMethod, opts, cache); err == nil ||
		!strings.Contains(err.Error(), "replayed request detected") {
		t.Fatalf("replay error = %v, want replayed-request rejection", err)
	}
	// A freshly signed request (new nonce) from the same key is accepted.
	ctx2 := signedIncoming(t, kp, internalTestMethod)
	if err := verifyAuthMetadata(ctx2, internalTestMethod, opts, cache); err != nil {
		t.Fatalf("fresh nonce rejected: %v", err)
	}
}

// --- outgoing signing ---

func TestAttachAuthMetadata(t *testing.T) {
	kp := mustKeyPair(t, "65")
	ctx, err := attachAuthMetadata(context.Background(), kp, internalTestMethod)
	if err != nil {
		t.Fatalf("attachAuthMetadata: %v", err)
	}
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		t.Fatal("no outgoing metadata attached")
	}
	get := func(key string) string {
		v := md.Get(key)
		if len(v) != 1 {
			t.Fatalf("metadata %q = %v, want exactly one value", key, v)
		}
		return v[0]
	}
	tsNs, err := strconv.ParseInt(get(MetadataTimestamp), 10, 64)
	if err != nil {
		t.Fatalf("timestamp %q: %v", get(MetadataTimestamp), err)
	}
	if d := time.Since(time.Unix(0, tsNs)); d < -10*time.Second || d > 10*time.Second {
		t.Errorf("timestamp skew from now = %v", d)
	}
	nonce, err := hex.DecodeString(get(MetadataNonce))
	if err != nil || len(nonce) != 16 {
		t.Fatalf("nonce = %q (err %v), want 16 bytes hex-encoded", get(MetadataNonce), err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(get(MetadataPublicKey))
	if err != nil || !bytes.Equal(pubBytes, kp.Public().Bytes()) {
		t.Fatalf("public key metadata does not match the signing key (err %v)", err)
	}
	sig, err := base64.StdEncoding.DecodeString(get(MetadataSignature))
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	payload := authPayload(tsNs, nonce, internalTestMethod)
	if err := kp.Public().Verify(payload, sig, AuthContext); err != nil {
		t.Errorf("signature does not verify against timestamp||nonce||method under AuthContext: %v", err)
	}

	// Two calls must not reuse a nonce.
	ctx2, err := attachAuthMetadata(context.Background(), kp, internalTestMethod)
	if err != nil {
		t.Fatal(err)
	}
	md2, _ := metadata.FromOutgoingContext(ctx2)
	if md2.Get(MetadataNonce)[0] == get(MetadataNonce) {
		t.Error("two signings reused the same nonce")
	}
}

func TestAttachAuthMetadataNilKey(t *testing.T) {
	if _, err := attachAuthMetadata(context.Background(), nil, internalTestMethod); err == nil ||
		!strings.Contains(err.Error(), "nil identity key pair") {
		t.Fatalf("error = %v, want nil-identity error", err)
	}
}

// --- PQ info extraction and interceptor injection ---

// fakeAuthInfo is a credentials.AuthInfo implementation that is not TLSInfo,
// used to prove extractPQInfo rejects non-TLS transports.
type fakeAuthInfo struct{}

func (fakeAuthInfo) AuthType() string { return "fake" }

func peerCtx(authInfo credentials.AuthInfo) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: authInfo})
}

func tlsPeerCtx(curve tls.CurveID, version uint16, suite uint16) context.Context {
	return peerCtx(credentials.TLSInfo{State: tls.ConnectionState{
		CurveID:     curve,
		Version:     version,
		CipherSuite: suite,
	}})
}

func TestExtractPQInfo(t *testing.T) {
	if _, ok := extractPQInfo(context.Background()); ok {
		t.Error("extractPQInfo succeeded without peer info")
	}
	if _, ok := extractPQInfo(peer.NewContext(context.Background(), &peer.Peer{})); ok {
		t.Error("extractPQInfo succeeded with an empty peer")
	}
	if _, ok := extractPQInfo(peerCtx(fakeAuthInfo{})); ok {
		t.Error("extractPQInfo succeeded with a non-TLS AuthInfo type")
	}

	info, ok := extractPQInfo(tlsPeerCtx(tls.X25519MLKEM768, tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256))
	if !ok {
		t.Fatal("extractPQInfo failed on a TLS 1.3 hybrid peer")
	}
	if info.Group != "X25519MLKEM768" || info.GroupID != uint32(tls.X25519MLKEM768) {
		t.Errorf("group = %q (0x%x), want X25519MLKEM768 (0x11ec)", info.Group, info.GroupID)
	}
	if !info.PostQuantum {
		t.Error("hybrid ML-KEM group not reported post-quantum")
	}
	if info.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion = %q, want TLS 1.3", info.TLSVersion)
	}
	if info.CipherSuite != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("CipherSuite = %q", info.CipherSuite)
	}
	if !strings.Contains(info.GroupDescription, "ML-KEM-768") {
		t.Errorf("GroupDescription = %q, want ML-KEM-768 mention", info.GroupDescription)
	}

	// A classical TLS 1.2 connection must be reported honestly.
	classical, ok := extractPQInfo(tlsPeerCtx(tls.X25519, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
	if !ok {
		t.Fatal("extractPQInfo failed on a classical peer")
	}
	if classical.PostQuantum || classical.Group != "X25519" {
		t.Errorf("classical connection misreported: %+v", classical)
	}
}

func TestPQInfoUnaryInterceptorInjectsContext(t *testing.T) {
	itc := PQInfoUnaryInterceptor()
	info := &grpc.UnaryServerInfo{FullMethod: internalTestMethod}

	var seenOK, seenPQ bool
	_, err := itc(tlsPeerCtx(tls.X25519MLKEM768, tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256), "req", info,
		func(ctx context.Context, _ any) (any, error) {
			pq, ok := PQInfoFromContext(ctx)
			seenOK, seenPQ = ok, pq.PostQuantum
			return "reply", nil
		})
	if err != nil {
		t.Fatalf("interceptor: %v", err)
	}
	if !seenOK || !seenPQ {
		t.Errorf("handler saw PQ info ok=%t pq=%t, want true/true", seenOK, seenPQ)
	}

	// Without TLS peer info the handler must see nothing rather than a
	// fabricated value.
	seenOK = true
	_, err = itc(context.Background(), "req", info, func(ctx context.Context, _ any) (any, error) {
		_, ok := PQInfoFromContext(ctx)
		seenOK = ok
		return "reply", nil
	})
	if err != nil {
		t.Fatalf("interceptor without peer: %v", err)
	}
	if seenOK {
		t.Error("handler saw PQ info on a non-TLS context")
	}
}

// fakeServerStream is a minimal grpc.ServerStream carrying only a context.
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }

func TestPQInfoStreamInterceptorInjectsContext(t *testing.T) {
	itc := PQInfoStreamInterceptor()
	info := &grpc.StreamServerInfo{FullMethod: internalTestMethod}

	var seenOK bool
	err := itc(nil, &fakeServerStream{ctx: tlsPeerCtx(tls.X25519MLKEM768, tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256)}, info,
		func(_ any, ss grpc.ServerStream) error {
			_, ok := PQInfoFromContext(ss.Context())
			seenOK = ok
			return nil
		})
	if err != nil {
		t.Fatalf("stream interceptor: %v", err)
	}
	if !seenOK {
		t.Error("stream handler saw no PQ info on a TLS stream")
	}

	seenOK = true
	err = itc(nil, &fakeServerStream{ctx: context.Background()}, info,
		func(_ any, ss grpc.ServerStream) error {
			_, ok := PQInfoFromContext(ss.Context())
			seenOK = ok
			return nil
		})
	if err != nil {
		t.Fatalf("stream interceptor without peer: %v", err)
	}
	if seenOK {
		t.Error("stream handler saw PQ info on a non-TLS stream")
	}
}

func TestMLDSAAuthStreamInterceptorEnforces(t *testing.T) {
	kp := mustKeyPair(t, "65")
	opts := AuthOptions{Trusted: []pqsig.PublicKey{kp.Public()}}
	itc := MLDSAAuthStreamInterceptor(opts)
	info := &grpc.StreamServerInfo{FullMethod: internalTestMethod}

	called := false
	handler := func(_ any, _ grpc.ServerStream) error {
		called = true
		return nil
	}
	if err := itc(nil, &fakeServerStream{ctx: signedIncoming(t, kp, internalTestMethod)}, info, handler); err != nil {
		t.Fatalf("valid stream rejected: %v", err)
	}
	if !called {
		t.Error("handler not invoked for a valid stream")
	}

	called = false
	err := itc(nil, &fakeServerStream{ctx: context.Background()}, info, handler)
	if err == nil || !strings.Contains(err.Error(), "missing metadata") {
		t.Fatalf("error = %v, want missing-metadata rejection", err)
	}
	if called {
		t.Error("handler invoked despite failed auth")
	}
}

// --- options defaults ---

func TestAuthOptionsWithDefaults(t *testing.T) {
	o := AuthOptions{}.withDefaults()
	if o.MaxClockSkew != 60*time.Second {
		t.Errorf("default MaxClockSkew = %v, want 60s", o.MaxClockSkew)
	}
	if o.Logger == nil {
		t.Error("default Logger is nil")
	}
	custom := AuthOptions{MaxClockSkew: time.Second, Logger: log.New(io.Discard, "", 0)}.withDefaults()
	if custom.MaxClockSkew != time.Second {
		t.Errorf("custom MaxClockSkew = %v, want 1s", custom.MaxClockSkew)
	}
}
