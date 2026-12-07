// End-to-end and API-surface tests for grpcpq: bufconn RPC round trips with
// and without ML-DSA request auth, rejection paths, trust-directory loading,
// interceptor composition, and a real-TLS gRPC test asserting the negotiated
// post-quantum group reaches callers via PQInfoFromContext / reply.Pq.
package grpcpq_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	greeterv1 "github.com/andrew-ships-stuff/go-post-quantum/gen/greeter/v1"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

const testMethod = "/greeter.v1.Greeter/SayHello"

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

func callCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// startBufconnServer runs a Greeter guarded by the full interceptor stack
// (PQ info + ML-DSA auth, unary and stream) on an in-process bufconn listener.
func startBufconnServer(t *testing.T, auth grpcpq.AuthOptions, streamCount int) *bufconn.Listener {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	impl := grpcpq.NewGreeterServer(nil)
	impl.StreamCount = streamCount
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			grpcpq.PQInfoUnaryInterceptor(),
			grpcpq.MLDSAAuthUnaryInterceptor(auth),
		),
		grpc.ChainStreamInterceptor(
			grpcpq.PQInfoStreamInterceptor(),
			grpcpq.MLDSAAuthStreamInterceptor(auth),
		),
	)
	grpcpq.RegisterGreeter(srv, impl)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return lis
}

func dialBufconn(t *testing.T, lis *bufconn.Listener, clientKP *pqsig.KeyPair) *grpc.ClientConn {
	t.Helper()
	opts := []grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
	if clientKP != nil {
		opts = append(opts,
			grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(clientKP)),
			grpc.WithChainStreamInterceptor(grpcpq.MLDSAAuthStreamClientInterceptor(clientKP)),
		)
	}
	conn, err := grpc.NewClient("passthrough:///bufnet", opts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// --- transport credential helpers ---

func TestServerTransportSecurityRequiresCert(t *testing.T) {
	if _, err := grpcpq.ServerTransportSecurity(tls.Certificate{}); err == nil {
		t.Fatal("ServerTransportSecurity accepted an empty certificate")
	}
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := grpcpq.ServerTransportSecurity(cert)
	if err != nil || creds == nil {
		t.Fatalf("ServerTransportSecurity(valid cert) = %v, %v", creds, err)
	}
}

func TestClientTransportSecurity(t *testing.T) {
	creds, err := grpcpq.ClientTransportSecurity("localhost", nil)
	if err != nil || creds == nil {
		t.Fatalf("ClientTransportSecurity = %v, %v", creds, err)
	}
}

// --- authenticated round trips over bufconn ---

func TestSignedUnaryAndStreamRoundTrip(t *testing.T) {
	clientKP := mustKeyPair(t, "65")
	lis := startBufconnServer(t, grpcpq.AuthOptions{Trusted: []pqsig.PublicKey{clientKP.Public()}}, 2)
	client := greeterv1.NewGreeterClient(dialBufconn(t, lis, clientKP))

	reply, err := client.SayHello(callCtx(t), &greeterv1.HelloRequest{Name: "Ada"})
	if err != nil {
		t.Fatalf("SayHello: %v", err)
	}
	if !strings.Contains(reply.GetMessage(), "Ada") {
		t.Errorf("message = %q, want it to address Ada", reply.GetMessage())
	}
	// bufconn carries no TLS: PQ info is honestly absent, not fabricated.
	if reply.GetPq() != nil {
		t.Errorf("Pq reported over a non-TLS transport: %+v", reply.GetPq())
	}

	stream, err := client.StreamGreetings(callCtx(t), &greeterv1.HelloRequest{Name: "Bob"})
	if err != nil {
		t.Fatalf("StreamGreetings: %v", err)
	}
	var messages []string
	for {
		msg, err := stream.Recv()
		if err != nil {
			break
		}
		messages = append(messages, msg.GetMessage())
	}
	if len(messages) != 2 {
		t.Fatalf("stream delivered %d greetings, want 2: %v", len(messages), messages)
	}
	if !strings.Contains(messages[0], "Greeting 1/2") || !strings.Contains(messages[1], "Greeting 2/2") {
		t.Errorf("unexpected greeting content: %v", messages)
	}
}

func TestMissingAuthRejected(t *testing.T) {
	lis := startBufconnServer(t, grpcpq.AuthOptions{AllowAny: true}, 2)
	client := greeterv1.NewGreeterClient(dialBufconn(t, lis, nil))

	_, err := client.SayHello(callCtx(t), &greeterv1.HelloRequest{Name: "Ada"})
	if err == nil {
		t.Fatal("unauthenticated unary RPC accepted")
	}
	if !strings.Contains(err.Error(), "missing x-pq-signature") {
		t.Errorf("error = %v, want missing-signature rejection", err)
	}

	stream, err := client.StreamGreetings(callCtx(t), &greeterv1.HelloRequest{Name: "Ada"})
	if err != nil {
		t.Fatalf("StreamGreetings: %v", err)
	}
	// Server-side stream rejection surfaces on the first Recv, not at stream
	// creation.
	if _, err := stream.Recv(); err == nil || !strings.Contains(err.Error(), "missing x-pq-signature") {
		t.Errorf("stream error = %v, want missing-signature rejection", err)
	}
}

func TestUntrustedKeyRejected(t *testing.T) {
	clientKP := mustKeyPair(t, "65")
	otherKP := mustKeyPair(t, "65")
	lis := startBufconnServer(t, grpcpq.AuthOptions{Trusted: []pqsig.PublicKey{otherKP.Public()}}, 2)
	client := greeterv1.NewGreeterClient(dialBufconn(t, lis, clientKP))

	_, err := client.SayHello(callCtx(t), &greeterv1.HelloRequest{Name: "Ada"})
	if err == nil {
		t.Fatal("RPC signed by an untrusted key accepted")
	}
	if !strings.Contains(err.Error(), "not trusted") {
		t.Errorf("error = %v, want not-trusted rejection", err)
	}
}

// --- trust directory loading ---

func TestTrustedKeysFromDirectory(t *testing.T) {
	dir := t.TempDir()
	alice := mustKeyPair(t, "44")
	bob := mustKeyPair(t, "87")
	for name, kp := range map[string]*pqsig.KeyPair{"alice.pub": alice, "bob.pub": bob} {
		pem, err := kp.MarshalPublicPEM()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Non-.pub files and subdirectories must be ignored even when invalid.
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte("secret-ish"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.pub"), 0o755); err != nil {
		t.Fatal(err)
	}

	keys, err := grpcpq.TrustedKeysFromDirectory(dir)
	if err != nil {
		t.Fatalf("TrustedKeysFromDirectory: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("loaded %d keys, want 2", len(keys))
	}
	got := map[string]bool{keys[0].Fingerprint(): true, keys[1].Fingerprint(): true}
	if !got[alice.Public().Fingerprint()] || !got[bob.Public().Fingerprint()] {
		t.Errorf("loaded fingerprints %v, want alice and bob", got)
	}
}

func TestTrustedKeysFromDirectoryErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.pub"), []byte("not a PEM file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := grpcpq.TrustedKeysFromDirectory(dir); err == nil {
		t.Fatal("directory with an invalid .pub accepted")
	} else if !strings.Contains(err.Error(), "bad.pub") {
		t.Errorf("error = %v, want it to name bad.pub", err)
	}
	if _, err := grpcpq.TrustedKeysFromDirectory(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing trust directory accepted")
	}
}

// --- interceptor composition and helpers ---

func TestChainInterceptorsOrder(t *testing.T) {
	var order []string
	mk := func(name string) grpc.UnaryServerInterceptor {
		return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			order = append(order, name)
			return handler(ctx, req)
		}
	}
	composed := grpcpq.ChainInterceptors(mk("a"), mk("b"))
	info := &grpc.UnaryServerInfo{FullMethod: testMethod}
	resp, err := composed(context.Background(), "req", info, func(_ context.Context, _ any) (any, error) {
		order = append(order, "handler")
		return "reply", nil
	})
	if err != nil || resp != "reply" {
		t.Fatalf("composed interceptor = (%v, %v)", resp, err)
	}
	if strings.Join(order, ",") != "a,b,handler" {
		t.Errorf("execution order = %v, want [a b handler] (left-to-right)", order)
	}
}

func TestPQInfoString(t *testing.T) {
	info := grpcpq.PQInfo{
		Group:       "X25519MLKEM768",
		GroupID:     0x11ec,
		PostQuantum: true,
		TLSVersion:  "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
	}
	want := "X25519MLKEM768 (0x11ec) pq=true over TLS 1.3/TLS_AES_128_GCM_SHA256"
	if got := info.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestPQInfoFromContextEmpty(t *testing.T) {
	if _, ok := grpcpq.PQInfoFromContext(context.Background()); ok {
		t.Fatal("PQInfoFromContext found info in a bare context")
	}
}

func TestNilIdentityClientInterceptors(t *testing.T) {
	unaryCalled, streamCalled := false, false
	invoker := func(_ context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		unaryCalled = true
		return nil
	}
	err := grpcpq.MLDSAAuthUnaryClientInterceptor(nil)(
		callCtx(t), testMethod, nil, nil, nil, invoker)
	if err == nil || !strings.Contains(err.Error(), "nil identity key pair") {
		t.Errorf("unary interceptor with nil identity = %v, want nil-identity error", err)
	}
	if unaryCalled {
		t.Error("unary invoker called despite nil identity")
	}
	streamer := func(_ context.Context, _ *grpc.StreamDesc, _ *grpc.ClientConn, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
		streamCalled = true
		return nil, nil
	}
	_, err = grpcpq.MLDSAAuthStreamClientInterceptor(nil)(
		callCtx(t), &grpc.StreamDesc{}, nil, testMethod, streamer)
	if err == nil || !strings.Contains(err.Error(), "nil identity key pair") {
		t.Errorf("stream interceptor with nil identity = %v, want nil-identity error", err)
	}
	if streamCalled {
		t.Error("stream streamer called despite nil identity")
	}
}

// --- real TLS: the negotiated PQ group must reach the caller ---

func TestGRPCTLSNegotiatesPQAndReportsInfo(t *testing.T) {
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverCreds, err := grpcpq.ServerTransportSecurity(cert)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(
		grpc.Creds(serverCreds),
		grpc.ChainUnaryInterceptor(grpcpq.PQInfoUnaryInterceptor()),
	)
	grpcpq.RegisterGreeter(srv, grpcpq.NewGreeterServer(nil))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	clientCreds, err := grpcpq.ClientTransportSecurity("localhost", pool)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient("passthrough:///"+lis.Addr().String(),
		grpc.WithTransportCredentials(clientCreds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	reply, err := greeterv1.NewGreeterClient(conn).SayHello(callCtx(t), &greeterv1.HelloRequest{Name: "PQ"})
	if err != nil {
		t.Fatalf("SayHello over TLS: %v", err)
	}
	pq := reply.GetPq()
	if pq == nil {
		t.Fatal("server reported no PQ info over a TLS transport")
	}
	if !pq.GetPostQuantum() {
		t.Errorf("negotiated group %q (0x%x) is not post-quantum", pq.GetGroup(), pq.GetGroupId())
	}
	if pq.GetGroup() != "X25519MLKEM768" || pq.GetGroupId() != uint32(tls.X25519MLKEM768) {
		t.Errorf("group = %q (0x%x), want X25519MLKEM768 (0x11ec)", pq.GetGroup(), pq.GetGroupId())
	}
	if pq.GetTlsVersion() != "TLS 1.3" {
		t.Errorf("TLS version = %q, want TLS 1.3", pq.GetTlsVersion())
	}
	if pq.GetCipherSuite() == "" {
		t.Error("cipher suite missing from PQ info")
	}
}
