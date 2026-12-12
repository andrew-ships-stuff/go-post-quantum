// Tests for the restapi REST scaffold: option validation, every handler via
// the exported Handler(), ML-DSA /echo signing (round trip, context binding,
// tamper detection, body limits), and end-to-end TLS behavior — PQ group
// negotiation, X-PQ-* headers, /pqinfo identity, StrictTLS13, and graceful
// shutdown.
package restapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

// --- helpers ---

// syncLog is a log.Writer safe for concurrent reads (the server logs from
// handler goroutines while the test reads after responses complete).
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	return cert
}

func testIdentity(t *testing.T) *pqsig.KeyPair {
	t.Helper()
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		t.Fatalf("generate ML-DSA identity: %v", err)
	}
	return kp
}

// trustAnchor builds a client pool that trusts the self-signed leaf directly.
func trustAnchor(t *testing.T, cert tls.Certificate) *x509.CertPool {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}

// reserveAddr binds port 0, reports the address, and releases it for
// NewServer's ListenAndServe. The TOCTOU window is acceptable in loopback
// tests; waitReady fails loudly if something stole the port.
func reserveAddr(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve address: %v", err)
	}
	addr := lis.Addr().String()
	if err := lis.Close(); err != nil {
		t.Fatalf("close reserved listener: %v", err)
	}
	return addr
}

func waitReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server at %s never became ready: %v", addr, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// startServer boots a real restapi.Server on a loopback port and registers
// cleanup that shuts it down and asserts ListenAndServe returned nil
// (documented ErrServerClosed mapping).
func startServer(t *testing.T, opts restapi.Options) (*restapi.Server, *syncLog) {
	t.Helper()
	logBuf := &syncLog{}
	opts.Logger = log.New(logBuf, "", 0)
	if opts.Addr == "" {
		opts.Addr = reserveAddr(t)
	}
	srv, err := restapi.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	waitReady(t, opts.Addr)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-done; err != nil {
			t.Errorf("ListenAndServe after Shutdown = %v, want nil", err)
		}
	})
	return srv, logBuf
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr %q: %v", addr, err)
	}
	return port
}

func httpClient(t *testing.T, cert tls.Certificate, maxVersion uint16) *http.Client {
	t.Helper()
	cfg := tlsq.ClientConfig("localhost", trustAnchor(t, cert), false)
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg},
		Timeout:   15 * time.Second,
	}
}

func do(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func newHandlerServer(t *testing.T, withIdentity bool) (http.Handler, *pqsig.KeyPair) {
	t.Helper()
	opts := restapi.Options{Cert: testCert(t)}
	var kp *pqsig.KeyPair
	if withIdentity {
		kp = testIdentity(t)
		opts.Identity = kp
	}
	srv, err := restapi.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv.Handler(), kp
}

// --- option validation and defaults ---

func TestNewServerRequiresCert(t *testing.T) {
	if _, err := restapi.NewServer(restapi.Options{}); err == nil {
		t.Fatal("NewServer accepted empty Options.Cert")
	}
}

func TestNewServerDefaults(t *testing.T) {
	srv, err := restapi.NewServer(restapi.Options{Cert: testCert(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.Addr(); got != ":8443" {
		t.Errorf("Addr() = %q, want \":8443\"", got)
	}
	if srv.Handler() == nil {
		t.Fatal("Handler() returned nil")
	}
}

// --- handlers over the plain (non-TLS) Handler() surface ---

func TestHealthz(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodGet, "/healthz", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got := w.Body.String(); got != "ok\n" {
		t.Errorf("body = %q, want %q", got, "ok\n")
	}
}

func TestRootAndNotFound(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodGet, "/", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "go-post-quantum REST example") {
		t.Errorf("root body missing summary: %q", body)
	}
	// Without TLS there is no negotiated group to report.
	if strings.Contains(body, "Negotiated key exchange") {
		t.Errorf("root body reported a negotiated group over a non-TLS request: %q", body)
	}
	if w := do(t, h, http.MethodGet, "/nope", ""); w.Code != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", w.Code)
	}
}

func TestPQInfoRequiresTLS(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodGet, "/pqinfo", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "TLS required") {
		t.Errorf("body = %q, want TLS-required error", w.Body.String())
	}
}

func TestPQPolicy(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodGet, "/.well-known/pq-policy", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var policy restapi.PQPolicy
	if err := json.Unmarshal(w.Body.Bytes(), &policy); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	if policy.Version != "1" {
		t.Errorf("version = %q, want 1", policy.Version)
	}
	if policy.Service != restapi.ServiceName {
		t.Errorf("service = %q, want %q", policy.Service, restapi.ServiceName)
	}
	want := map[string]bool{
		"X25519MLKEM768":     false,
		"SecP256r1MLKEM768":  false,
		"SecP384r1MLKEM1024": false,
		"MLKEM1024":          false,
	}
	for _, g := range policy.Groups {
		if _, ok := want[g]; ok {
			want[g] = true
		}
	}
	for g, seen := range want {
		if !seen {
			t.Errorf("policy groups missing %q (got %v)", g, policy.Groups)
		}
	}
	if !strings.Contains(policy.Transport, "X25519MLKEM768") {
		t.Errorf("transport statement missing hybrid group: %q", policy.Transport)
	}
	if !strings.Contains(policy.Signature, "ML-DSA") {
		t.Errorf("signature statement missing ML-DSA: %q", policy.Signature)
	}
}

func TestEchoRejectsNonPost(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	if w := do(t, h, http.MethodGet, "/echo", ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /echo status = %d, want 405", w.Code)
	}
}

func TestEchoInvalidJSON(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodPost, "/echo", "not json")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "invalid JSON") {
		t.Errorf("body = %q, want invalid-JSON error", w.Body.String())
	}
}

func TestEchoUnsigned(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	w := do(t, h, http.MethodPost, "/echo", `{"message":"hi"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp restapi.EchoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Echo != "hi" || resp.Signed || resp.Signature != "" {
		t.Errorf("unexpected unsigned echo: %+v", resp)
	}
}

func TestEchoBodyLimit(t *testing.T) {
	h, _ := newHandlerServer(t, false)
	// Larger than the handler's 1 MiB MaxBytesReader cap.
	big := `{"message":"` + strings.Repeat("a", (1<<20)+64) + `"}`
	w := do(t, h, http.MethodPost, "/echo", big)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized body status = %d, want 400", w.Code)
	}
}

func TestEchoSignedRoundTrip(t *testing.T) {
	h, kp := newHandlerServer(t, true)
	w := do(t, h, http.MethodPost, "/echo", `{"message":"hello pq"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp restapi.EchoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Signed {
		t.Fatal("response not signed despite configured identity")
	}
	if resp.Echo != "hello pq" {
		t.Errorf("echo = %q, want %q", resp.Echo, "hello pq")
	}
	if resp.Context != restapi.EchoSignContext {
		t.Errorf("sign context = %q, want %q", resp.Context, restapi.EchoSignContext)
	}
	if !strings.Contains(resp.SignatureAlgorithm, "ML-DSA") || !strings.Contains(resp.SignatureAlgorithm, "FIPS 204") {
		t.Errorf("signature algorithm = %q, want ML-DSA + FIPS 204 annotation", resp.SignatureAlgorithm)
	}
	if resp.IdentityFingerprint != kp.Public().Fingerprint() {
		t.Errorf("fingerprint = %q, want %q", resp.IdentityFingerprint, kp.Public().Fingerprint())
	}
	nonce, err := hex.DecodeString(resp.Nonce)
	if err != nil || len(nonce) != 16 {
		t.Fatalf("nonce = %q (err %v), want 16 random bytes hex-encoded", resp.Nonce, err)
	}
	// The embedded public key must load and match the server identity.
	pubPEM, err := base64.StdEncoding.DecodeString(resp.IdentityPublicKeyPEM)
	if err != nil {
		t.Fatalf("decode embedded public key: %v", err)
	}
	pub, err := pqsig.LoadPublicPEM(pubPEM)
	if err != nil {
		t.Fatalf("load embedded public key: %v", err)
	}
	if pub.Fingerprint() != kp.Public().Fingerprint() {
		t.Error("embedded public key does not match server identity")
	}
	// VerifyEchoSignature must accept the honest response and return the
	// server fingerprint.
	fp, err := restapi.VerifyEchoSignature(&resp)
	if err != nil {
		t.Fatalf("VerifyEchoSignature: %v", err)
	}
	if fp != kp.Public().Fingerprint() {
		t.Errorf("VerifyEchoSignature fingerprint = %q, want %q", fp, kp.Public().Fingerprint())
	}
}

func TestEchoSignatureTamperDetection(t *testing.T) {
	h, _ := newHandlerServer(t, true)
	w := do(t, h, http.MethodPost, "/echo", `{"message":"hello pq"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var base restapi.EchoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &base); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, err := restapi.VerifyEchoSignature(&base); err != nil {
		t.Fatalf("baseline verification failed: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(r *restapi.EchoResponse)
		want   string
	}{
		{
			name:   "tampered echo message",
			mutate: func(r *restapi.EchoResponse) { r.Echo = "evil" },
			want:   "verification failed",
		},
		{
			name: "tampered signature",
			mutate: func(r *restapi.EchoResponse) {
				sig, err := base64.StdEncoding.DecodeString(r.Signature)
				if err != nil {
					t.Fatalf("decode signature: %v", err)
				}
				sig[len(sig)/2] ^= 0x01
				r.Signature = base64.StdEncoding.EncodeToString(sig)
			},
			want: "verification failed",
		},
		{
			name:   "wrong sign context",
			mutate: func(r *restapi.EchoResponse) { r.Context = "some-other/protocol/v1" },
			want:   "unexpected signature context",
		},
		{
			name:   "unsigned response",
			mutate: func(r *restapi.EchoResponse) { r.Signed = false },
			want:   "not signed",
		},
		{
			name:   "invalid public key encoding",
			mutate: func(r *restapi.EchoResponse) { r.IdentityPublicKeyPEM = "!!!not-base64!!!" },
			want:   "decode public key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := base
			tc.mutate(&resp)
			if _, err := restapi.VerifyEchoSignature(&resp); err == nil {
				t.Fatal("verification succeeded on tampered response")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestEchoSignatureRejectsValidOtherProtocolSignature(t *testing.T) {
	h, kp := newHandlerServer(t, true)
	w := do(t, h, http.MethodPost, "/echo", `{"message":"hello pq"}`)
	var resp restapi.EchoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	nonce, err := hex.DecodeString(resp.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	payload := append(nonce, []byte(resp.Echo)...)
	const otherContext = "some-other/protocol/v1"
	sig, err := kp.Sign(payload, otherContext)
	if err != nil {
		t.Fatal(err)
	}
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
	resp.Context = otherContext
	if _, err := restapi.VerifyEchoSignature(&resp); err == nil {
		t.Fatal("accepted a valid signature from another protocol")
	}
}

func TestEchoNoncesAreFresh(t *testing.T) {
	h, _ := newHandlerServer(t, true)
	var nonces, sigs []string
	for i := 0; i < 2; i++ {
		w := do(t, h, http.MethodPost, "/echo", `{"message":"same"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		var resp restapi.EchoResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		nonces = append(nonces, resp.Nonce)
		sigs = append(sigs, resp.Signature)
	}
	if nonces[0] == nonces[1] {
		t.Error("two echoes reused the same nonce")
	}
	if sigs[0] == sigs[1] {
		t.Error("two echoes produced identical signatures (nonce not bound?)")
	}
}

// --- end-to-end over real TLS ---

func TestE2EPQHandshakeAndEndpoints(t *testing.T) {
	cert := testCert(t)
	kp := testIdentity(t)
	srv, logBuf := startServer(t, restapi.Options{Cert: cert, Identity: kp})
	client := httpClient(t, cert, 0)
	base := "https://localhost:" + portOf(t, srv.Addr())

	// /pqinfo over TLS: PQ headers, JSON summary, server identity.
	resp, err := client.Get(base + "/pqinfo")
	if err != nil {
		t.Fatalf("GET /pqinfo: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-PQ-Post-Quantum"); got != "true" {
		t.Errorf("X-PQ-Post-Quantum = %q, want true", got)
	}
	if got := resp.Header.Get("X-PQ-Group"); got != "X25519MLKEM768" {
		t.Errorf("X-PQ-Group = %q, want X25519MLKEM768 (Go 1.27 defaults prefer the hybrid)", got)
	}
	if got := resp.Header.Get("X-PQ-Group-ID"); !strings.HasPrefix(got, "0x11ec") {
		t.Errorf("X-PQ-Group-ID = %q, want 0x11ec prefix", got)
	}
	if resp.Header.Get("X-PQ-Cipher-Suite") == "" {
		t.Error("X-PQ-Cipher-Suite header missing")
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var info restapi.PQInfoResponse
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatalf("decode /pqinfo: %v", err)
	}
	if info.Connection.Version != "TLS 1.3" {
		t.Errorf("TLS version = %q, want TLS 1.3", info.Connection.Version)
	}
	if !info.Connection.Group.PostQuantum || info.Connection.Group.ID != tls.X25519MLKEM768 {
		t.Errorf("connection group = %+v, want post-quantum X25519MLKEM768", info.Connection.Group)
	}
	if !info.Server.SignatureEnabled {
		t.Error("server reports signing disabled despite configured identity")
	}
	if info.Server.GoVersion != runtime.Version() {
		t.Errorf("go_version = %q, want %q", info.Server.GoVersion, runtime.Version())
	}
	if info.Server.IdentityFingerprint != kp.Public().Fingerprint() {
		t.Errorf("identity fingerprint = %q, want %q", info.Server.IdentityFingerprint, kp.Public().Fingerprint())
	}
	if info.Notice == "" {
		t.Error("notice missing from /pqinfo")
	}
	pubPEM, err := base64.StdEncoding.DecodeString(info.Server.IdentityPublicKeyPEM)
	if err != nil {
		t.Fatalf("decode identity public key: %v", err)
	}
	if _, err := pqsig.LoadPublicPEM(pubPEM); err != nil {
		t.Errorf("identity public key does not load: %v", err)
	}

	// Signed /echo end to end.
	echoResp, err := client.Post(base+"/echo", "application/json", strings.NewReader(`{"message":"e2e"}`))
	if err != nil {
		t.Fatalf("POST /echo: %v", err)
	}
	defer echoResp.Body.Close()
	echoBody, err := io.ReadAll(echoResp.Body)
	if err != nil {
		t.Fatalf("read echo body: %v", err)
	}
	var echo restapi.EchoResponse
	if err := json.Unmarshal(echoBody, &echo); err != nil {
		t.Fatalf("decode echo: %v", err)
	}
	if fp, err := restapi.VerifyEchoSignature(&echo); err != nil {
		t.Errorf("VerifyEchoSignature over e2e response: %v", err)
	} else if fp != kp.Public().Fingerprint() {
		t.Errorf("verified fingerprint = %q, want %q", fp, kp.Public().Fingerprint())
	}

	// Middleware logged the negotiated group.
	logged := logBuf.String()
	if !strings.Contains(logged, "group=X25519MLKEM768") || !strings.Contains(logged, "pq=true") {
		t.Errorf("request log missing PQ group details:\n%s", logged)
	}
}

func TestE2ETLS12StillServedWithClassicalKEX(t *testing.T) {
	cert := testCert(t)
	srv, _ := startServer(t, restapi.Options{Cert: cert})
	client := httpClient(t, cert, tls.VersionTLS12)
	resp, err := client.Get("https://localhost:" + portOf(t, srv.Addr()) + "/healthz")
	if err != nil {
		t.Fatalf("TLS 1.2 client rejected by non-strict server: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	// TLS 1.2 cannot carry the hybrid groups: the posture must be reported
	// honestly as not post-quantum.
	if got := resp.Header.Get("X-PQ-Post-Quantum"); got != "false" {
		t.Errorf("X-PQ-Post-Quantum over TLS 1.2 = %q, want false", got)
	}
}

func TestE2EStrictTLS13RejectsTLS12(t *testing.T) {
	cert := testCert(t)
	srv, _ := startServer(t, restapi.Options{Cert: cert, StrictTLS13: true})
	base := "https://localhost:" + portOf(t, srv.Addr()) + "/healthz"

	tls12 := httpClient(t, cert, tls.VersionTLS12)
	if resp, err := tls12.Get(base); err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2 client accepted by StrictTLS13 server")
	}

	tls13 := httpClient(t, cert, 0)
	resp, err := tls13.Get(base)
	if err != nil {
		t.Fatalf("TLS 1.3 client against strict server: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-PQ-Post-Quantum"); got != "true" {
		t.Errorf("X-PQ-Post-Quantum = %q, want true", got)
	}
}
