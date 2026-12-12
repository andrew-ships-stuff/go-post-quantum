// Package restapi provides a PQ-capable REST/HTTP
// service scaffold built on the Go standard library.
//
// It wires together:
//
//   - PQ-capable TLS (lib/tlsq): Go's default group list offers the
//     X25519MLKEM768 hybrid post-quantum key exchange on TLS 1.3 connections.
//     The package deliberately never sets CurvePreferences.
//   - per-request PQ introspection: every request's negotiated group and
//     cipher suite are logged and returned in response headers (X-PQ-*) and
//     JSON bodies, so you can watch the post-quantum negotiation happen.
//   - optional ML-DSA response signing (lib/pqsig): the /echo endpoint
//     signs its payload with an ML-DSA-65 key (FIPS 204), demonstrating
//     post-quantum digital signatures at the application layer.
//
// Usage:
//
//	srv, err := restapi.NewServer(restapi.Options{
//		Addr:     ":8443",
//		Cert:     cert, // from tlsq.EnsureCertFiles / SelfSigned
//		Identity: kp,   // optional *pqsig.KeyPair for response signing
//	})
//	if err != nil { log.Fatal(err) }
//	log.Fatal(srv.ListenAndServe())
package restapi

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

// ServiceName identifies this service in PQ info responses.
const ServiceName = "go-post-quantum/restapi demo"

// EchoSignContext binds /echo signatures to this endpoint.
const EchoSignContext = "go-post-quantum/restapi/echo/v1"

// Options configures the REST server.
type Options struct {
	// Addr is the listen address (default ":8443").
	Addr string
	// Cert is the server's TLS certificate (required).
	Cert tls.Certificate
	// Identity optionally signs /echo responses with ML-DSA. When nil,
	// /echo responds without a signature.
	Identity *pqsig.KeyPair
	// StrictTLS13 requires TLS 1.3 (the version carrying the post-quantum
	// hybrid groups). When false, TLS 1.2 clients are still served (with
	// classical key exchange).
	StrictTLS13 bool
	// Logger receives per-request PQ diagnostics (default: std log).
	Logger *log.Logger
	// ReadHeaderTimeout guards against slowloris (default 5s).
	ReadHeaderTimeout time.Duration
}

// Server is the configured REST service.
type Server struct {
	opts   Options
	logger *log.Logger
	srv    *http.Server
	mux    *http.ServeMux
}

// NewServer validates options and builds the HTTP handler stack.
func NewServer(opts Options) (*Server, error) {
	if opts.Cert.Certificate == nil {
		return nil, fmt.Errorf("restapi: Options.Cert is required")
	}
	if opts.Addr == "" {
		opts.Addr = ":8443"
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.ReadHeaderTimeout == 0 {
		opts.ReadHeaderTimeout = 5 * time.Second
	}

	s := &Server{opts: opts, logger: opts.Logger}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/", s.handleRoot)
	s.mux.HandleFunc("/pqinfo", s.handlePQInfo)
	s.mux.HandleFunc("/echo", s.handleEcho)
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/.well-known/pq-policy", s.handlePQPolicy)

	tlsCfg := tlsq.ServerConfig(opts.Cert)
	if opts.StrictTLS13 {
		tlsCfg = tlsq.StrictServerConfig(opts.Cert)
	}
	s.srv = &http.Server{
		Addr:              opts.Addr,
		Handler:           s.pqLoggingMiddleware(s.mux),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: opts.ReadHeaderTimeout,
	}
	return s, nil
}

// Handler returns the composed HTTP handler (useful for tests).
func (s *Server) Handler() http.Handler { return s.srv.Handler }

// ListenAndServe starts the HTTPS server. Certificates must be present in
// opts.Cert; no file-based certificate loading is performed here.
func (s *Server) ListenAndServe() error {
	s.logger.Printf("restapi: listening on %s (TLS, PQ-capable defaults)", s.opts.Addr)
	err := s.srv.ListenAndServeTLS("", "")
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error { return s.srv.Shutdown(ctx) }

// Addr returns the configured listen address.
func (s *Server) Addr() string { return s.srv.Addr }

// --- middleware ---

// pqLoggingMiddleware logs the negotiated key exchange group per request and
// adds X-PQ-* response headers so clients can observe the handshake outcome.
func (s *Server) pqLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			info := tlsq.Inspect(r.TLS)
			w.Header().Set("X-PQ-Group", info.Group.Name)
			w.Header().Set("X-PQ-Group-ID", fmt.Sprintf("0x%x (%d)", uint16(info.Group.ID), info.Group.ID))
			w.Header().Set("X-PQ-Post-Quantum", fmt.Sprintf("%t", info.Group.PostQuantum))
			w.Header().Set("X-PQ-Cipher-Suite", info.CipherSuite)
			s.logger.Printf("restapi: %s %s from %s — group=%s pq=%t cipher=%s",
				r.Method, r.URL.Path, r.RemoteAddr, info.Group.Name, info.Group.PostQuantum, info.CipherSuite)
		}
		next.ServeHTTP(w, r)
	})
}

// --- DTOs ---

// PQInfoResponse is the JSON body of GET /pqinfo.
type PQInfoResponse struct {
	Connection tlsq.Connection `json:"connection"`
	Server     ServerInfo      `json:"server"`
	Notice     string          `json:"notice,omitempty"`
}

// ServerInfo describes the service's cryptographic identity.
type ServerInfo struct {
	Service              string `json:"service"`
	GoVersion            string `json:"go_version"`
	SignatureEnabled     bool   `json:"signature_enabled"`
	SignatureAlgorithm   string `json:"signature_algorithm,omitempty"`
	IdentityFingerprint  string `json:"identity_fingerprint,omitempty"`
	IdentityPublicKeyPEM string `json:"identity_public_key_pem,omitempty"` // base64 PEM
}

// EchoRequest is the JSON body accepted by POST /echo.
type EchoRequest struct {
	Message string `json:"message"`
}

// EchoResponse is the JSON body returned by POST /echo. When the server has
// an ML-DSA identity configured, the echo is signed and the signature plus
// public key are returned so clients can verify post-quantum authenticity.
type EchoResponse struct {
	Echo                 string `json:"echo"`
	Nonce                string `json:"nonce"`
	Signed               bool   `json:"signed"`
	Signature            string `json:"signature,omitempty"` // base64
	SignatureAlgorithm   string `json:"signature_algorithm,omitempty"`
	IdentityFingerprint  string `json:"identity_fingerprint,omitempty"`
	IdentityPublicKeyPEM string `json:"identity_public_key_pem,omitempty"` // base64 PEM
	Context              string `json:"sign_context,omitempty"`
}

// PQPolicy is the JSON body of GET /.well-known/pq-policy — a machine-
// readable statement of the service's post-quantum posture, inspired by
// well-known security policy documents.
type PQPolicy struct {
	Version   string   `json:"version"`
	Service   string   `json:"service"`
	Transport string   `json:"transport_security"`
	Groups    []string `json:"post_quantum_groups_preferred"`
	Signature string   `json:"application_signatures"`
	Notes     string   `json:"notes"`
}

// --- handlers ---

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	line := "go-post-quantum REST example.\n"
	if r.TLS != nil {
		info := tlsq.Inspect(r.TLS)
		line += fmt.Sprintf("\nNegotiated key exchange: %s (group 0x%x) — post-quantum: %t\n",
			info.Group.Name, uint16(info.Group.ID), info.Group.PostQuantum)
		line += fmt.Sprintf("Cipher suite:             %s\n", info.CipherSuite)
		line += fmt.Sprintf("TLS version:              %s\n", info.Version)
		line += "\nTry: GET /pqinfo, POST /echo {\"message\":\"hi\"}, GET /.well-known/pq-policy\n"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, line)
}

func (s *Server) handlePQInfo(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "TLS required"})
		return
	}
	resp := PQInfoResponse{
		Connection: tlsq.Inspect(r.TLS),
		Server: ServerInfo{
			Service:   ServiceName,
			GoVersion: runtime.Version(),
		},
		Notice: tlsq.Notice(),
	}
	if s.opts.Identity != nil {
		pub := s.opts.Identity.Public()
		pubPEM, _ := pub.MarshalPEM()
		resp.Server.SignatureEnabled = true
		resp.Server.SignatureAlgorithm = pub.Params.String() + " (FIPS 204)"
		resp.Server.IdentityFingerprint = pub.Fingerprint()
		resp.Server.IdentityPublicKeyPEM = base64.StdEncoding.EncodeToString(pubPEM)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEcho(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req EchoRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	resp := EchoResponse{Echo: req.Message}
	if s.opts.Identity != nil {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nonce failure"})
			return
		}
		// Signed payload: nonce || message, context-bound to this endpoint.
		payload := append(append([]byte{}, nonce...), []byte(req.Message)...)
		sig, err := s.opts.Identity.Sign(payload, EchoSignContext)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sign failure"})
			return
		}
		pub := s.opts.Identity.Public()
		pubPEM, _ := pub.MarshalPEM()
		resp.Nonce = hex.EncodeToString(nonce)
		resp.Signed = true
		resp.Signature = base64.StdEncoding.EncodeToString(sig)
		resp.SignatureAlgorithm = pub.Params.String() + " (FIPS 204)"
		resp.IdentityFingerprint = pub.Fingerprint()
		resp.IdentityPublicKeyPEM = base64.StdEncoding.EncodeToString(pubPEM)
		resp.Context = EchoSignContext
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, "ok\n")
}

func (s *Server) handlePQPolicy(w http.ResponseWriter, _ *http.Request) {
	policy := PQPolicy{
		Version: "1",
		Service: ServiceName,
		Transport: "TLS 1.2+ with Go default groups; TLS 1.3 peers can negotiate " +
			"the X25519MLKEM768 hybrid post-quantum key exchange (FIPS 203 ML-KEM-768 + X25519)",
		Groups: []string{
			"X25519MLKEM768",
			"SecP256r1MLKEM768",
			"SecP384r1MLKEM1024",
			"MLKEM1024",
		},
		Signature: "Optional ML-DSA (FIPS 204) application-layer response signing",
		Notes: "TLS key exchange and certificate signatures are separate. The default demo " +
			"certificate uses ECDSA P-256; Go 1.27 also supports ML-DSA X.509. " +
			"Inspect the negotiated group and verified certificate on each connection.",
	}
	writeJSON(w, http.StatusOK, policy)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// VerifyEchoSignature verifies an EchoResponse's ML-DSA signature against
// its embedded public key, returning the key's fingerprint. Clients should
// compare the fingerprint against an out-of-band trusted value (the response
// carries the key for demo convenience; real deployments pin keys).
func VerifyEchoSignature(resp *EchoResponse) (fingerprint string, err error) {
	if resp == nil {
		return "", fmt.Errorf("restapi: nil response")
	}
	if !resp.Signed {
		return "", fmt.Errorf("restapi: response is not signed")
	}
	pubPEM, err := base64.StdEncoding.DecodeString(resp.IdentityPublicKeyPEM)
	if err != nil {
		return "", fmt.Errorf("restapi: decode public key: %w", err)
	}
	pub, err := pqsig.LoadPublicPEM(pubPEM)
	if err != nil {
		return "", err
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return "", fmt.Errorf("restapi: decode signature: %w", err)
	}
	nonce, err := hex.DecodeString(resp.Nonce)
	if err != nil {
		return "", fmt.Errorf("restapi: decode nonce: %w", err)
	}
	payload := append(append([]byte{}, nonce...), []byte(resp.Echo)...)
	if resp.Context != EchoSignContext {
		return "", fmt.Errorf("restapi: unexpected signature context %q", resp.Context)
	}
	if err := pub.Verify(payload, sig, EchoSignContext); err != nil {
		return "", fmt.Errorf("restapi: signature verification failed: %w", err)
	}
	return pub.Fingerprint(), nil
}
